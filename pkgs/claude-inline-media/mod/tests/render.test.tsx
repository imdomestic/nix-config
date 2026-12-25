import { expect, test } from 'claude-code/testing'

const reply = (text: string) =>
  ({
    plugin: 'inline-media',
    surface: 'terminal',
    component: 'AssistantMessage',
    props: { text, isFirstOfReply: true },
    viewport: { columns: 100, rows: 40 },
  }) as const

test('inline math reaches the engine as Unicode', async ($, on) => {
  // Nothing draws beneath the plugin: this hook stands for the engine.
  on('ui.render', { component: 'AssistantMessage' }, ($, e) => {
    const { Text } = $.ui.resolve(e)
    return <Text>engine: {e.props.text}</Text>
  })

  const ui = await $.ui.mount(reply('so $x^2 + y_1$ holds, at $5 and $10'))
  expect((await ui.find({ type: 'Text', text: /engine/ }))?.text).toBe(
    'engine: so x² + y₁ holds, at $5 and $10',
  )
  await ui.unmount()
})

test('display math goes under the part the engine draws', async ($, on) => {
  on('ui.render', { component: 'AssistantMessage' }, ($, e) => {
    const { Text } = $.ui.resolve(e)
    return <Text>engine: {e.props.text}</Text>
  })

  const ui = await $.ui.mount(reply('Gaussian:\n\n$$\n\\int e^{-x^2} dx\n$$\n\nso $a$ is done.'))
  expect((await ui.find({ type: 'Text', text: /engine/ }))?.text).toBe('engine: Gaussian:')
  // Not rendered yet: the formula shows as Unicode until its picture is in.
  expect((await ui.find({ type: 'Text', text: /∫/ }))?.text).toBe('∫ e^(−x²) dx')
  expect((await ui.find({ type: 'Markdown' }))?.text).toBe('so a is done.')
  await ui.unmount()
})

test('a reply without math is left to the engine', async ($, on) => {
  on('ui.render', { component: 'AssistantMessage' }, ($, e) => {
    const { Text } = $.ui.resolve(e)
    return <Text>engine: {e.props.text}</Text>
  })

  const ui = await $.ui.mount(reply('plain words, `$HOME` in code'))
  expect((await ui.find({ type: 'Text' }))?.text).toBe('engine: plain words, `$HOME` in code')
  await ui.unmount()
})

test('an image line in a reply becomes a picture slot', async ($, on) => {
  on('ui.render', { component: 'AssistantMessage' }, ($, e) => {
    const { Text } = $.ui.resolve(e)
    return <Text>engine: {e.props.text}</Text>
  })

  // Tests have no file system: the slot says why there is no picture.
  const ui = await $.ui.mount(reply('The chart:\n\n![p95 latency](/tmp/chart.png)\n\nand a [link](https://x.y).'))
  expect((await ui.find({ type: 'Text', text: /engine/ }))?.text).toBe('engine: The chart:')
  expect((await ui.find({ type: 'Text', text: /p95 latency/ }))?.text).toMatch(/^\[p95 latency\] inline-media: /)
  expect((await ui.find({ type: 'Markdown' }))?.text).toBe('and a [link](https://x.y).')
  await ui.unmount()
})
