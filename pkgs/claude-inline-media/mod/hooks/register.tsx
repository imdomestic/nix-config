import type { EngineInterface, Register } from 'claude-code'

import { decodedBytes, fitCells, hasImage, pngSize, splitImages } from './images'
import type { ImageSegment, MarkdownSegment } from './images'
import { hasMath, inlineToUnicode, splitDisplayMath, toUnicode } from './latex'

// Rex's cell at 2x; the terminal scales a picture to its cells anyway.
const CELL = { width: 18, height: 36 }
// The reply's bullet column, plus a margin.
const INDENT = 2
// A picture is drawn no taller than this many rows.
const MAX_ROWS = 16
// Bigger PNGs, and every other format, are redrawn at most this many pixels a side.
const THUMB_PX = 1000
const DIRECT_PNG_BYTES = 1_500_000

type Formula = { png: string; columns: number; rows: number } | { error: string }
type Job = { latex: string; color: string; maxColumns: number }
type Picture = { png: string; width: number; height: number } | { error: string }
type DisplaySegment = { kind: 'display'; latex: string }

// The caches start empty on a reload and fill again.
const formulas = new Map<string, Formula>()
const formulasInFlight = new Map<string, Promise<void>>()
const pictures = new Map<string, Promise<Picture>>()
let color = '#c5c9c7'
let home = ''

const jobId = (job: Job) => `${job.color} ${job.maxColumns} ${job.latex}`
const errorText = (error: unknown) => (error instanceof Error ? error.message : String(error))
const widthFor = (viewport: { columns: number } | undefined) =>
  Math.min(255, Math.max(8, (viewport?.columns ?? 100) - INDENT - 2))

// Renders every formula not yet drawn or under way in one node run, and
// waits for all of them. The main screen never draws a printed reply again,
// so a reply waits for its pictures rather than swapping them in later.
async function renderFormulas($: EngineInterface, jobs: Job[]) {
  const fresh = new Map<string, Job>()
  for (const job of jobs) {
    const id = jobId(job)
    if (!formulas.has(id) && !formulasInFlight.has(id)) fresh.set(id, job)
  }
  if (fresh.size > 0) {
    const run = runMathJax($, fresh)
    for (const id of fresh.keys()) formulasInFlight.set(id, run)
  }
  await Promise.all(jobs.map(job => formulasInFlight.get(jobId(job))))
}

// render.mjs runs on the node its shebang names; the package points it at
// one from the store.
async function runRenderer(
  $: EngineInterface,
  work: { formulas?: Array<Job & { id: string }>; pictures?: Array<{ id: string; path: string }> },
) {
  const { exitCode, stdout, stderr } = await $.process.run([`${$.plugin.root}/render/render.mjs`], {
    stdin: JSON.stringify({ cellWidthPx: CELL.width, cellHeightPx: CELL.height, thumbPx: THUMB_PX, ...work }),
    timeoutMs: 20_000,
  })
  if (exitCode !== 0) throw new Error(stderr.trim().split('\n').pop() || `render.mjs exited ${exitCode}`)
  return JSON.parse(stdout) as { formulas: Record<string, Formula>; pictures: Record<string, Picture> }
}

async function runMathJax($: EngineInterface, batch: Map<string, Job>) {
  try {
    const results = (await runRenderer($, { formulas: [...batch].map(([id, job]) => ({ id, ...job })) })).formulas
    for (const id of batch.keys()) formulas.set(id, results[id] ?? { error: 'no result' })
  } catch (error) {
    for (const id of batch.keys()) formulas.set(id, { error: errorText(error) })
  } finally {
    for (const id of batch.keys()) formulasInFlight.delete(id)
  }
}

// A PNG of a PNG, JPEG, GIF or SVG file.
async function thumbnail($: EngineInterface, path: string): Promise<Picture> {
  return (await runRenderer($, { pictures: [{ id: 'one', path }] })).pictures.one ?? { error: 'no result' }
}

function picture(key: string, load: () => Promise<Picture>): Promise<Picture> {
  let pending = pictures.get(key)
  if (pending === undefined) {
    pending = load().catch(error => ({ error: errorText(error) }))
    pictures.set(key, pending)
  }
  return pending
}

function filePicture($: EngineInterface, path: string) {
  const full = path.startsWith('~/') ? `${home}${path.slice(1)}` : path
  return picture(full, async () => {
    if (/\.png$/i.test(full)) {
      const { base64 } = await $.fs.read(full, { as: 'bytes' })
      const size = pngSize(base64)
      if (size && decodedBytes(base64) <= DIRECT_PNG_BYTES) return { png: base64, ...size }
    }
    return thumbnail($, full)
  })
}

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    const theme = (await $.config.list()).find(row => row.key === 'theme')?.value
    // Kanso Pearl's and Kanso Zen's foregrounds, the themes Rex uses here.
    color = String(theme ?? '').includes('light') ? '#22262d' : '#c5c9c7'
    home = (await $.env.get('HOME')) ?? ''
    return next(e)
  })

  on('ui.render', { component: 'AssistantMessage' }, async ($, e, next) => {
    const text = e.props.text
    if (e.surface !== 'terminal' || !(hasMath(text) || hasImage(text))) return next(e)

    const segments = splitDisplayMath(text).flatMap<MarkdownSegment | ImageSegment | DisplaySegment>(segment =>
      segment.kind === 'markdown' ? splitImages(segment.text) : [segment],
    )
    if (segments.every(segment => segment.kind === 'markdown')) {
      const rewritten = inlineToUnicode(text)
      return rewritten === text ? next(e) : next({ ...e, props: { ...e.props, text: rewritten } })
    }

    const maxColumns = widthFor(e.viewport)
    const jobOf = (latex: string): Job => ({ latex, color, maxColumns })
    const files = new Map<string, Promise<Picture>>()
    for (const segment of segments) {
      if (segment.kind === 'image') files.set(segment.path, filePicture($, segment.path))
    }
    await renderFormulas($, segments.flatMap(segment => (segment.kind === 'display' ? [jobOf(segment.latex)] : [])))
    const loaded = new Map<string, Picture>()
    for (const [path, pending] of files) loaded.set(path, await pending)

    const { Box, Text, Markdown, Image } = $.ui.resolve(e)
    // The engine draws the first markdown part, bullet and all; the rest
    // goes under it at the bullet's indent.
    const first = segments[0]?.kind === 'markdown' ? segments.shift() : undefined
    const headText = first?.kind === 'markdown' ? inlineToUnicode(first.text).trim() : ''
    const head = await next({ ...e, props: { ...e.props, text: headText || ' ' } })

    const body = segments.map((segment, index) => {
      if (segment.kind === 'markdown') {
        const part = inlineToUnicode(segment.text).trim()
        return part ? (
          <Box marginTop={1}>
            <Markdown key={`md-${index}`} text={part} />
          </Box>
        ) : null
      }
      if (segment.kind === 'image') {
        const shown = loaded.get(segment.path)
        const alt = segment.alt || segment.path
        if (shown === undefined || 'error' in shown) {
          return (
            <Box marginTop={1}>
              <Text dimColor>
                [{alt}] inline-media: {shown && 'error' in shown ? shown.error : 'not loaded'}
              </Text>
            </Box>
          )
        }
        const cells = fitCells(shown.width, shown.height, CELL, maxColumns, MAX_ROWS)
        return (
          <Box marginTop={1}>
            <Image source={{ png: shown.png }} columns={cells.columns} rows={cells.rows} alt={alt} />
          </Box>
        )
      }
      const formula = formulas.get(jobId(jobOf(segment.latex)))
      const alt = toUnicode(segment.latex) || ' '
      if (formula === undefined || 'error' in formula) {
        return (
          <Box marginTop={1} flexDirection="column">
            <Text>{alt}</Text>
            {formula && <Text dimColor>inline-media: {formula.error}</Text>}
          </Box>
        )
      }
      return (
        <Box marginTop={1}>
          <Image source={{ png: formula.png }} columns={formula.columns} rows={formula.rows} alt={alt} />
        </Box>
      )
    })

    return (
      <Box flexDirection="column">
        {head}
        <Box flexDirection="column" paddingLeft={INDENT}>
          {body}
        </Box>
      </Box>
    )
  })
}
