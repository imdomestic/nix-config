#!/bin/sh
# Line 1 approximates the user's Starship prompt: username, os, directory, git branch/status, time.
# Line 2 mirrors the Codex status_line: model+effort, context left, rate limits, tokens, cost.
input=$(cat)
cwd=$(echo "$input" | jq -r '.workspace.current_dir // .cwd')
model=$(echo "$input" | jq -r '.model.display_name // empty')
effort=$(echo "$input" | jq -r '.effort.level // empty')
ctx_left=$(echo "$input" | jq -r '.context_window.remaining_percentage // empty')
rl_5h=$(echo "$input" | jq -r '.rate_limits.five_hour.used_percentage // empty')
rl_7d=$(echo "$input" | jq -r '.rate_limits.seven_day.used_percentage // empty')
cost=$(echo "$input" | jq -r '.cost.total_cost_usd // empty')
transcript=$(echo "$input" | jq -r '.transcript_path // empty')

user=$(whoami)
dir="$cwd"
case "$dir" in
  "$HOME") dir="~" ;;
  "$HOME"/*) dir="~/${dir#"$HOME"/}" ;;
esac

# Starship-style truncation to last 3 components
dir=$(echo "$dir" | awk -F/ '{ if (NF>3) printf "%s/%s/%s", $(NF-2), $(NF-1), $NF; else print $0 }')

# os glyph: Apple on macOS, NixOS (nerd font) elsewhere
case "$(uname -s)" in
  Darwin) os='\357\243\277' ;;
  *) os='\357\214\223' ;;
esac

# username (bright-blue), os (bold blue), directory (bold cyan)
printf '\033[94m%s\033[0m \033[1;34m'"$os"'\033[0m \033[1;36m%s\033[0m' "$user" "$dir"

# git branch (bold purple) and status (bold red)
if git -C "$cwd" --no-optional-locks rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  branch=$(git -C "$cwd" --no-optional-locks symbolic-ref --short HEAD 2>/dev/null || git -C "$cwd" --no-optional-locks rev-parse --short HEAD 2>/dev/null)
  st=$(git -C "$cwd" --no-optional-locks status --porcelain 2>/dev/null)
  flags=""
  echo "$st" | grep -q '^??' && flags="${flags}?"
  echo "$st" | grep -q '^.[MD]' && flags="${flags}!"
  echo "$st" | grep -q '^[MADRC]' && flags="${flags}+"
  printf ' on \033[1;35m\356\202\240 %s\033[0m' "$branch"
  [ -n "$flags" ] && printf ' \033[1;31m[%s]\033[0m' "$flags"
fi

printf ' \033[2m[ %s ]\033[0m\n' "$(date +%T)"

# --- Line 2 ---
sep=' \033[2m│\033[0m '

# Color a percentage: $1 value, $2 "high-good" or "high-bad"
pct_color() {
  awk -v v="$1" -v m="$2" 'BEGIN {
    if (m == "high-good") v = 100 - v
    if (v >= 80) print "31"; else if (v >= 50) print "33"; else print "32"
  }'
}

# Format a token count as 1.2k / 3.4M
fmt_tok() {
  awk -v n="$1" 'BEGIN {
    if (n >= 1000000) printf "%.1fM", n / 1000000
    else if (n >= 1000) printf "%.1fk", n / 1000
    else printf "%d", n
  }'
}

# model-with-reasoning
printf '\033[1;35m%s\033[0m' "$model"
[ -n "$effort" ] && printf ' \033[35m%s\033[0m' "$effort"

# context-remaining
if [ -n "$ctx_left" ]; then
  printf "$sep"'ctx \033[%sm%s%% left\033[0m' "$(pct_color "$ctx_left" high-good)" "$ctx_left"
fi

# five-hour and weekly limits (remaining %)
left_of() {
  awk -v v="$1" 'BEGIN { r = 100 - v; if (r < 0) r = 0; printf "%d", r }'
}
if [ -n "$rl_5h" ] || [ -n "$rl_7d" ]; then
  printf "$sep"
  if [ -n "$rl_5h" ]; then
    l=$(left_of "$rl_5h")
    printf '5h \033[%sm%s%%\033[0m' "$(pct_color "$l" high-good)" "$l"
  fi
  [ -n "$rl_5h" ] && [ -n "$rl_7d" ] && printf ' · '
  if [ -n "$rl_7d" ]; then
    l=$(left_of "$rl_7d")
    printf '7d \033[%sm%s%%\033[0m' "$(pct_color "$l" high-good)" "$l"
  fi
  printf ' left'
fi

# used-tokens and total-output-tokens, summed over the session transcript and its
# subagents. Each API response is counted once (deduped by message id); cache reads
# are excluded so the context isn't recounted on every turn.
if [ -n "$transcript" ] && [ -f "$transcript" ]; then
  totals=$(cat "$transcript" "${transcript%.jsonl}"/subagents/*.jsonl 2>/dev/null \
    | jq -r 'select(.type == "assistant" and .message.usage != null)
             | .message.usage as $u
             | [.message.id, ($u.input_tokens // 0) + ($u.cache_creation_input_tokens // 0), ($u.output_tokens // 0)]
             | @tsv' 2>/dev/null \
    | awk -F'\t' '{ if ($2 > in_[$1]) in_[$1] = $2; if ($3 > out_[$1]) out_[$1] = $3 }
                  END { for (k in in_) { i += in_[k]; o += out_[k] } printf "%d %d", i + o, o }')
  used=${totals% *}
  out=${totals#* }
  if [ -n "$used" ] && [ "$used" -gt 0 ] 2>/dev/null; then
    printf "$sep"'tok \033[36m%s\033[0m \033[2m(out %s)\033[0m' "$(fmt_tok "$used")" "$(fmt_tok "$out")"
  fi
fi

# estimated-thread-cost
if [ -n "$cost" ]; then
  printf "$sep"'\033[33m$%s\033[0m' "$(awk -v c="$cost" 'BEGIN { printf "%.2f", c }')"
fi
