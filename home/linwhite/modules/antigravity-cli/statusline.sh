#!/usr/bin/env bash
# Antigravity CLI status line mirroring linwhite's Pi Claude-Code style & Flat White palette:
#
#   ~/…/nix-config |  main [+1 !2 ?1 ↑1] | Gemini Neon high | ctx 149.3k/1.05M (14.2%) | 5h 94% · 7d 98% left (1h58m) | $0.42
#
# Runs on every render, so it uses one jq call and at most one non-locking git status call.

input=$(cat)

# Flat White truecolor palette (matches home/linwhite/modules/flat-white/palette.nix).
C_RST=$'\033[0m'
C_TEXT=$'\033[38;2;238;238;236m'    # #eeeeec foreground
C_ACCENT=$'\033[38;2;108;153;187m'  # #6c99bb color4 (mdLink / accent)
C_SUCCESS=$'\033[38;2;165;194;97m'  # #a5c261 color2
C_WARN=$'\033[38;2;255;198;109m'    # #ffc66d color3
C_ERROR=$'\033[38;2;210;82;82m'     # #d25252 color1
C_CYAN=$'\033[38;2;127;200;200m'    # #7fc8c8 color6
C_PURPLE=$'\033[38;2;209;151;217m'  # #d197d9 color5
C_DIM=$'\033[38;2;124;124;124m'     # #7c7c7c color8 (dim / muted)

fg() { printf '%s%s%s' "$1" "$2" "$C_RST"; }

# Joined on US (0x1f), not whitespace: bash collapses IFS whitespace so empty fields would shift left.
IFS=$'\x1f' read -r cwd model effort ctx_pct ctx_limit cost r5 r7 reset_sec extra_quota cycle_mode vim_mode running_subagents task_count <<<"$(
  jq -r '
    def num_or_neg1: if type == "number" then . else -1 end;
    def bucket_label($k):
      if ($k | test("5h|five|hour"; "i")) then "5h"
      elif ($k | test("week|7d"; "i")) then "7d"
      else ($k | sub("^(gemini|claude|3p)[-_]"; ""))
      end;

    (.model.display_name // .model.id // "no-model") as $model |
    ($model | ascii_downcase) as $ml |
    ([(.quota // {}) | to_entries[]
      | select((.value.remaining_fraction | type) == "number" and (.value.disabled != true))
      | {
          key: .key,
          label: bucket_label(.key),
          rem: (.value.remaining_fraction * 100 | if . < 0 then 0 elif . > 100 then 100 else . end),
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
          | "\(.label):\(.rem | round)"
        ] | join(",")
      )
      end
    ) as $extra |
    ([(.subagents // [])[] | select(.status == "running")] | length) as $running_subs |
    [
      (.workspace.current_dir // .cwd // ""),
      $model,
      (.model.effort // ""),
      (.context_window.used_percentage | num_or_neg1),
      (.context_window.context_window_size | num_or_neg1),
      (.cost.total_usd | num_or_neg1),
      ($b5.rem // -1),
      ($b7.rem // -1),
      $reset,
      $extra,
      (.cycle_mode // ""),
      (.vim.mode // ""),
      $running_subs,
      (.task_count // 0)
    ] | join("\u001f")
  ' <<<"$input"
)"

round() { printf '%.0f' "${1:--1}" 2>/dev/null || printf '%s' -1; }

# Format token counts matching Pi's statusline.ts (1.25M / 14.2k / 842).
fmt_tokens() {
  awk -v t="$1" 'BEGIN {
    if (t >= 1000000) {
      s = sprintf("%.2f", t / 1000000)
      sub(/\.?0+$/, "", s)
      printf "%sM", s
    } else if (t >= 1000) {
      s = sprintf("%.1f", t / 1000)
      sub(/\.0$/, "", s)
      printf "%sk", s
    } else {
      printf "%.0f", t
    }
  }'
}

fmt_pct() {
  awk -v p="$1" 'BEGIN {
    s = sprintf("%.1f", p)
    sub(/\.0$/, "", s)
    printf "%s%%", s
  }'
}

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

# Remaining quota color (high = good, matching claude-code statusline).
rem_color() {
  if (($1 <= 20)); then
    printf '%s' "$C_ERROR"
  elif (($1 <= 50)); then
    printf '%s' "$C_WARN"
  else
    printf '%s' "$C_SUCCESS"
  fi
}

# Context usage color (matching Pi's statusline.ts thresholds: >=90 error, >=70 warn).
ctx_color() {
  awk -v p="$1" -v err="$C_ERROR" -v warn="$C_WARN" -v ok="$C_SUCCESS" 'BEGIN {
    if (p >= 90) printf "%s", err
    else if (p >= 70) printf "%s", warn
    else printf "%s", ok
  }'
}

sep=" $(fg "$C_DIM" "|") "
out=''
add_group() { [ -n "$out" ] && out+="$sep"; out+="$1"; }

# 1. Working directory (shortened like Pi's shortCwd)
if [ -n "$cwd" ]; then
  if [ "$cwd" = "$HOME" ]; then
    short_cwd="~"
  elif [[ "$cwd" == "$HOME"/* ]]; then
    short_cwd="~/${cwd#"$HOME"/}"
  else
    short_cwd="$cwd"
  fi
  short_cwd=$(awk -F/ '{ if (NF <= 4) print $0; else print "…/" $(NF-2) "/" $(NF-1) "/" $NF }' <<<"$short_cwd")
  add_group "$(fg "$C_ACCENT" "$short_cwd")"

  # 2. Git branch + status markers (matching Pi's statusline.ts)
  branch=''
  conflicted=0 staged=0 modified=0 renamed=0 deleted=0 untracked=0 stashed=0 ahead=0 behind=0
  skip_next=0
  while IFS= read -r -d '' record; do
    if ((skip_next)); then
      skip_next=0
      continue
    fi
    case "$record" in
      "# branch.head "*)
        head=${record#\# branch.head }
        if [ "$head" = "(detached)" ]; then
          branch="HEAD"
        else
          branch="$head"
        fi
        ;;
      "# branch.ab "*)
        ab=${record#\# branch.ab }
        ahead_s=${ab%% *}
        behind_s=${ab#* }
        ahead=${ahead_s#+}
        behind=${behind_s#-}
        ;;
      "# stash "*)
        stashed=${record#\# stash }
        ;;
      "? "*)
        ((untracked++))
        ;;
      "u "*)
        ((conflicted++))
        ;;
      "1 "* | "2 "*)
        xy=${record:2:2}
        idx=${xy:0:1}
        wt=${xy:1:1}
        [ "$idx" != "." ] && ((staged++))
        if [ "$wt" = "M" ] || [ "$wt" = "T" ]; then ((modified++)); fi
        if [ "$idx" = "R" ] || [ "$wt" = "R" ]; then ((renamed++)); fi
        if [ "$idx" = "D" ] || [ "$wt" = "D" ]; then ((deleted++)); fi
        [[ "$record" == "2 "* ]] && skip_next=1
        ;;
    esac
  done < <(git -C "$cwd" --no-optional-locks status --porcelain=v2 --branch --show-stash -z 2>/dev/null)

  if [ -n "$branch" ]; then
    markers=''
    add_marker() { [ -n "$markers" ] && markers+=' '; markers+="$(fg "$1" "$2")"; }
    ((conflicted > 0)) && add_marker "$C_ERROR" "=${conflicted}"
    ((staged > 0)) && add_marker "$C_SUCCESS" "+${staged}"
    ((modified > 0)) && add_marker "$C_WARN" "!${modified}"
    ((renamed > 0)) && add_marker "$C_WARN" "»${renamed}"
    ((deleted > 0)) && add_marker "$C_ERROR" "✘${deleted}"
    ((untracked > 0)) && add_marker "$C_DIM" "?${untracked}"
    ((stashed > 0)) && add_marker "$C_DIM" "\$${stashed}"
    ((ahead > 0)) && add_marker "$C_SUCCESS" "↑${ahead}"
    ((behind > 0)) && add_marker "$C_WARN" "↓${behind}"

    git_part=$(fg "$C_SUCCESS" $'\xee\x82\xa0 '"$branch")
    if [ -n "$markers" ]; then
      git_part+=" $(fg "$C_DIM" "[")${markers}$(fg "$C_DIM" "]")"
    fi
    add_group "$git_part"
  fi
fi

# 3. Model + effort (matches Pi's "<accent model> <dim effort>" style)
model_base="$model"
if [ -n "$effort" ]; then
  model_lower=$(tr '[:upper:]' '[:lower:]' <<<"$model")
  effort_lower=$(tr '[:upper:]' '[:lower:]' <<<"$effort")
  if [[ "$model_lower" == *" ($effort_lower)" ]]; then
    suffix_len=$((${#effort} + 3))
    model_base=${model:0:${#model}-suffix_len}
  fi
  model_part="$(fg "$C_ACCENT" "$model_base") $(fg "$C_DIM" "$effort_lower")"
else
  model_part="$(fg "$C_ACCENT" "$model_base")"
fi
add_group "$model_part"

# 4. Context window usage (matches Pi's "ctx <used>/<limit> (<pct>%)")
ctx_limit_int=$(round "$ctx_limit")
if [ "$ctx_pct" != "-1" ] && [ -n "$ctx_pct" ]; then
  pct_str=$(fmt_pct "$ctx_pct")
  pct_col=$(ctx_color "$ctx_pct")
  if ((ctx_limit_int > 0)); then
    used_tok=$(awk -v p="$ctx_pct" -v lim="$ctx_limit_int" 'BEGIN { printf "%.0f", p * lim / 100 }')
    counts="$(fmt_tokens "$used_tok")/$(fmt_tokens "$ctx_limit_int")"
    add_group "$(fg "$C_DIM" "ctx") $(fg "$C_TEXT" "$counts") $(fg "$pct_col" "(${pct_str})")"
  else
    add_group "$(fg "$C_DIM" "ctx") $(fg "$pct_col" "$pct_str")"
  fi
elif ((ctx_limit_int > 0)); then
  # Unknown before first response or after compaction; mirror Pi and never display as zero.
  add_group "$(fg "$C_DIM" "ctx") $(fg "$C_TEXT" "?/$(fmt_tokens "$ctx_limit_int")")"
fi

# 5. Quota remaining & reset time (Antigravity / Claude Code style)
r5_int=$(round "$r5")
r7_int=$(round "$r7")
reset_int=$(round "$reset_sec")
quota_part=''

if ((r5_int >= 0 && r7_int >= 0)); then
  quota_part="$(fg "$C_DIM" "5h") $(fg "$(rem_color "$r5_int")" "${r5_int}%") $(fg "$C_DIM" "· 7d") $(fg "$(rem_color "$r7_int")" "${r7_int}%") $(fg "$C_DIM" "left")"
elif [ -n "$extra_quota" ]; then
  IFS=',' read -r -a pairs <<<"$extra_quota"
  for pair in "${pairs[@]}"; do
    label=${pair%%:*}
    val=${pair#*:}
    [ -n "$quota_part" ] && quota_part+=" $(fg "$C_DIM" "·") "
    quota_part+="$(fg "$C_DIM" "$label") $(fg "$(rem_color "$val")" "${val}%")"
  done
  [ -n "$quota_part" ] && quota_part+=" $(fg "$C_DIM" "left")"
fi

if [ -n "$quota_part" ]; then
  if ((reset_int > 0)); then
    quota_part+=" $(fg "$C_DIM" "($(fmt_eta "$reset_int"))")"
  fi
  add_group "$quota_part"
fi

# 6. Session cost (only when > 0)
if [ "$cost" != "-1" ] && [ -n "$cost" ]; then
  cost_str=$(awk -v c="$cost" 'BEGIN { if (c > 0) printf "%.2f", c }')
  [ -n "$cost_str" ] && add_group "$(fg "$C_WARN" "\$${cost_str}")"
fi

# 7. Active mode / vim / running subagents & background tasks
meta_parts=''
add_meta() { [ -n "$meta_parts" ] && meta_parts+=' '; meta_parts+="$1"; }

case "$cycle_mode" in
  plan) add_meta "$(fg "$C_CYAN" "plan")" ;;
  accept-edits) add_meta "$(fg "$C_SUCCESS" "accept-edits")" ;;
  auto) add_meta "$(fg "$C_WARN" "auto")" ;;
esac

[ -n "$vim_mode" ] && add_meta "$(fg "$C_CYAN" "[$vim_mode]")"

if ((running_subagents > 0)); then
  add_meta "$(fg "$C_PURPLE" "sub:${running_subagents}")"
fi
if ((task_count > 0)); then
  add_meta "$(fg "$C_PURPLE" "bg:${task_count}")"
fi

[ -n "$meta_parts" ] && add_group "$meta_parts"

printf '%s\n' "$out"
