#!/usr/bin/env bash
# Runs a command under pin audit and posts the result on a pull request, one comment updated in place.
# Inputs come from the environment, see action.yml.
set -euo pipefail

marker='<!-- scoutbin/pin -->'

fail() {
  echo "::error::$*"
  exit 1
}

emit() {
  {
    echo "action=$1"
    echo "comment-id=${2:-}"
  } >>"$GITHUB_OUTPUT"
}

[ "$EVENT_NAME" = pull_request ] ||
  fail "Only the pull_request event is supported, not $EVENT_NAME. pull_request_target gives a write token to a workflow that handles untrusted pull request code."
command -v pin >/dev/null || fail "pin is not on PATH."
[[ $HEAD_SHA =~ ^[0-9a-f]{40,64}$ ]] || fail "The pull request head is not a commit id."
[[ $PR_NUMBER =~ ^[0-9]+$ ]] || fail "The pull request number is not a number."
case $INPUT_FAIL_ON_FINDINGS in
  true | false) ;;
  *) fail "fail-on-findings must be true or false." ;;
esac
[[ $INPUT_WORKING_DIRECTORY$INPUT_LOCK =~ [[:cntrl:]] ]] &&
  fail "working-directory and lock must not contain control characters."
[ -n "$INPUT_LOCK" ] || fail "lock must not be empty."

# The input is workflow-author text like a run step, so it is parsed with bash word rules and no wrapper shell.
args=()
eval "args=($INPUT_RUN)"
[ "${#args[@]}" -gt 0 ] || fail "run must not be empty."

body_file="$(mktemp)"
trap 'rm -f "$body_file"' EXIT
report="$RUNNER_TEMP/pin-report.json"

pin_args=(audit --lock "$INPUT_LOCK" --report "$report" --comment "$body_file")
[ "$INPUT_FAIL_ON_FINDINGS" = true ] && pin_args+=(--fail-on-findings)

status=0
(cd "$INPUT_WORKING_DIRECTORY" && env -u INPUT_TOKEN pin "${pin_args[@]}" -- "${args[@]}") || status=$?
echo "exit-code=$status" >>"$GITHUB_OUTPUT"
echo "report=$report" >>"$GITHUB_OUTPUT"

[ "$status" -ne 125 ] || fail "pin failed before it could audit the command."
[ "$(head -n 1 "$body_file")" = "$marker" ] ||
  fail "pin did not write a comment body."

if [ "$HEAD_REPO" != "$GITHUB_REPOSITORY" ]; then
  echo "::notice::The token is read-only on pull requests from forks, so no comment is posted."
  emit skipped
  exit "$status"
fi

command -v gh >/dev/null || fail "gh is not on PATH."
api="repos/$GITHUB_REPOSITORY/issues"

# The author check keeps a comment that only copies the marker from being edited.
rows="$(GH_TOKEN="$INPUT_TOKEN" gh api --paginate "$api/$PR_NUMBER/comments" \
  --jq '.[] | [.id, .user.login, ((.body // "") | split("\n")[0] | rtrimstr("\r"))] | @tsv')"
id=""
while IFS=$'\t' read -r row_id login first_line; do
  if [ "$login" = "$INPUT_AUTHOR" ] && [ "$first_line" = "$marker" ]; then
    id="$row_id"
    break
  fi
done <<<"$rows"

if [ -z "$id" ]; then
  id="$(GH_TOKEN="$INPUT_TOKEN" gh api -X POST "$api/$PR_NUMBER/comments" -F "body=@$body_file" --jq .id)"
  echo "Created comment $id."
  emit created "$id"
  exit "$status"
fi

current="$(GH_TOKEN="$INPUT_TOKEN" gh api "$api/comments/$id" --jq .body)"
if [ "${current//$'\r'/}" = "$(cat "$body_file")" ]; then
  echo "Comment $id is up to date."
  emit unchanged "$id"
  exit "$status"
fi

GH_TOKEN="$INPUT_TOKEN" gh api -X PATCH "$api/comments/$id" -F "body=@$body_file" --jq .id >/dev/null
echo "Updated comment $id."
emit updated "$id"
exit "$status"
