#!/bin/bash
# 由 launchd 每 10 分钟运行一次：提交 → 拉取 → 推送。
# pull 冲突时会中止合并（笔记文件保持原样，不会出现冲突标记），然后发系统通知，等你手动处理。
set -uo pipefail

VAULT="$HOME/Library/Mobile Documents/iCloud~md~obsidian/Documents/Vault"
export GIT_DIR="$HOME/.local/share/vault.git"
export GIT_WORK_TREE="$VAULT"
GIT=/usr/bin/git

log()    { echo "$(date '+%F %T') $*"; }
notify() { /usr/bin/osascript -e "display notification \"$1\" with title \"Vault 备份\"" >/dev/null 2>&1; }
fail()   { log "✗ $*"; notify "$*"; exit 1; }

cd "$VAULT" || fail "进不去 vault 目录"
# 没有 iCloud Drive 权限时 cd 照样成功，要到读目录时才报 Operation not permitted
/bin/ls >/dev/null 2>&1 || fail "读不了 iCloud Drive：系统设置 → 隐私与安全性 → 完全磁盘访问权限，加入 /bin/bash"
if [ -f "$GIT_DIR/MERGE_HEAD" ]; then
  fail "有未完成的合并，备份已暂停，需要手动处理"
fi

"$GIT" add -A || fail "git add 失败"
if ! "$GIT" diff --cached --quiet; then
  "$GIT" commit -q -m "vault backup: $(date '+%F %T')" || fail "commit 失败"
  log "committed"
fi

if ! "$GIT" pull -q --no-rebase --no-edit origin main; then
  "$GIT" merge --abort 2>/dev/null
  fail "pull 冲突或失败，已中止合并，需要手动处理"
fi

if [ -n "$("$GIT" log origin/main..HEAD --oneline)" ]; then
  "$GIT" push -q origin main || fail "push 失败"
  log "pushed"
fi
