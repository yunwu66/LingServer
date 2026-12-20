set -eu
export PYTHONDONTWRITEBYTECODE=1
py=/opt/lingdesktop/venv/bin/python
"$py" oauth_candidate.py
export LING_DESKTOP_AUTO_START=0
export LING_OAUTH_APP_DIR="$PWD/fixture/auth"
export PYTHONPATH="$LING_OAUTH_APP_DIR:$PWD/fixture/candidate:/opt/lingserver-v2/app"
export SUITE_SECTION=oauth
"$py" fixture/candidate/smoke_desktop.py --no-live >output 2>errors || {
  grep -E '^  File |^[A-Za-z]+Error|^Exception' errors |tail -10 | cut -c1-120
  exit 1
}
tail -20 output
