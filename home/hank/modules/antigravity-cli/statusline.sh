#!/usr/bin/env bash
# Antigravity CLI status line (ported from Claude Code's statusline.sh).
#
#   ~/Development/max |  main | Gemini Helium (High) | $0.42 ctx:14% 5h:12% 7d:6% resets:1h58m
#
# Runs on every render, so it does one jq and at most one git per call.

input=$(cat)

# Joined on US (0x1f), not a tab/space: bash collapses IFS whitespace, so an
# absent field would shift every later field left.
IFS=$'\x1f' read -r cwd model effort cost ctx r5 r7 reset_sec extra_quota <<<"$(
  jq -r '
    def num_or_neg1: if type == "number" then . else -1 end;
    def bucket_label($k):
      if ($k | test("5h|five|hour"; "i")) then "5h"
      elif ($k | test("week|7d"; "i")) then "7d"
      else ($k | sub("^(gemini|claude|3p)[-_]"; ""))
      end;

    (.model.display_name // .model.id // "Antigravity") as $model |
    ($model | ascii_downcase) as $ml |
    ([(.quota // {}) | to_entries[]
      | select((.value.remaining_fraction | type) == "number" and (.value.disabled != true))
      | {
          key: .key,
          label: bucket_label(.key),
          used: ((1 - .value.remaining_fraction) * 100 | if . < 0 then 0 elif . > 100 then 100 else . end),
          reset: (.value.reset_in_seconds | num_or_neg1)
        }
    ]) as $all |
    (
      if ($ml | test("claude|anthropic")) then
        [$all[] | select(.key | test("claude|3p"; "i"))]
      elif ($ml | test("gemini")) then
        [$all[] | select(.key | test("gemini"; "i"))]
      else
        []
      end
    ) as $family |
    (if ($family | length) > 0 then $family else $all end) as $buckets |
    ([$buckets[] | select(.label == "5h")][0] // null) as $b5 |
    ([$buckets[] | select(.label == "7d")][0] // null) as $b7 |
    (
      if ($b5 != null and $b5.reset > 0) then $b5.reset
      else ([$buckets[] | select(.reset > 0)][0].reset // -1)
      end
    ) as $reset |
    (
      if ($b5 != null and $b7 != null) then ""
      else (
        [$buckets[]
          | "\(.label):\(.used | round)"
        ] | join(",")
      )
      end
    ) as $extra |
    [
      (.workspace.current_dir // .cwd // ""),
      $model,
      (.model.effort // ""),
      (.cost.total_usd | num_or_neg1),
      (.context_window.used_percentage | num_or_neg1),
      ($b5.used // -1),
      ($b7.used // -1),
      $reset,
      $extra
    ] | join("\u001f")
  ' <<<"$input"
)"

# jq hands back floats; the percentages below want integers.
round() { printf '%.0f' "${1:--1}" 2>/dev/null || printf '%s' -1; }
ctx=$(round "$ctx")
r5=$(round "$r5")
r7=$(round "$r7")
reset_sec=$(round "$reset_sec")

# Green while there is room, yellow when it is worth noticing, red when close.
lim_color() { if (($1 >= 80)); then echo 31; elif (($1 >= 50)); then echo 33; else echo 32; fi; }

fmt_eta() {
  local left=$1
  ((left < 0)) && left=0
  if ((left >= 86400)); then
    printf '%dd%dh' $((left / 86400)) $((left % 86400 / 3600))
  elif ((left >= 3600)); then
    printf '%dh%02dm' $((left / 3600)) $((left % 3600 / 60))
  else
    printf '%dm' $((left / 60))
  fi
}

sep=$' \033[2m|\033[0m '
lc=''
add_group() { [ -n "$lc" ] && lc+=$sep; lc+=$1; }

if [ -n "$cwd" ]; then
  # Path: $HOME as ~, and never more than the last three segments.
  short_cwd=${cwd/#$HOME/\~}
  short_cwd=$(awk -F/ '{ if (NF <= 4) print $0; else print "…/" $(NF-2) "/" $(NF-1) "/" $NF }' <<<"$short_cwd")
  add_group "$(printf '\033[34m%s\033[0m' "$short_cwd")"

  # --no-optional-locks so a concurrent git command can never stall the prompt.
  branch=$(git -C "$cwd" --no-optional-locks branch --show-current 2>/dev/null)
  # U+E0A0, the Powerline branch glyph, written as explicit UTF-8 bytes.
  [ -n "$branch" ] &&
    add_group "$(printf '\033[32m\xee\x82\xa0 %s\033[0m' "$branch")"
fi

# Don't repeat effort when display_name already includes it (e.g. "Gemini Helium (High)").
model_lower=$(tr '[:upper:]' '[:lower:]' <<<"$model")
if [ -n "$effort" ] && [[ "$model_lower" != *"($effort)"* && "$model_lower" != *" $effort" ]]; then
  add_group "$(printf '\033[36m%s\033[0m \033[2m%s\033[0m' "$model" "$effort")"
else
  add_group "$(printf '\033[36m%s\033[0m' "$model")"
fi

usage=''
add_usage() { [ -n "$usage" ] && usage+=' '; usage+=$1; }

if [ "$cost" != "-1" ] && [ -n "$cost" ]; then
  add_usage "$(printf '\033[2m$\033[0m%.2f' "$cost")"
fi

if ((ctx >= 0)); then
  add_usage "$(printf '\033[2mctx:\033[0m\033[%sm%d%%\033[0m' "$(lim_color "$ctx")" "$ctx")"
fi

if ((r5 >= 0 && r7 >= 0)); then
  add_usage \
    "$(printf '\033[2m5h:\033[0m\033[%sm%d%%\033[0m \033[2m7d:\033[0m\033[%sm%d%%\033[0m' \
      "$(lim_color "$r5")" "$r5" "$(lim_color "$r7")" "$r7")"
elif [ -n "$extra_quota" ]; then
  IFS=',' read -r -a pairs <<<"$extra_quota"
  for pair in "${pairs[@]}"; do
    label=${pair%%:*}
    val=${pair#*:}
    add_usage "$(printf '\033[2m%s:\033[0m\033[%sm%d%%\033[0m' "$label" "$(lim_color "$val")" "$val")"
  done
fi

if ((reset_sec > 0)); then
  add_usage "$(printf '\033[2mresets:\033[0m%s' "$(fmt_eta "$reset_sec")")"
fi

[ -n "$usage" ] && add_group "$usage"

printf '%s\n' "$lc"
