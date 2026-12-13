from pathlib import Path
import re

project_dir = Path(__file__).resolve().parent

base = (project_dir / 'inition-review.sh').read_text()
fixes = (project_dir / 'inition-hardening.sh').read_text()
names = re.findall(r'^([a-zA-Z_][a-zA-Z_0-9]*)\(\) \{', fixes, re.M)
base = base[:base.rindex('parse_args "$@"')]
matches = list(re.finditer(r'^([a-zA-Z_][a-zA-Z_0-9]*)\(\)\s*\{', base, re.M))
for i in reversed(range(len(matches))):
    match = matches[i]
    if match.group(1) in names:
        end = matches[i+1].start() if i+1 < len(matches) else len(base)
        base = base[:match.start()] + base[end:]
# The hardened implementation and all helper functions are defined before entry.
base += '\n' + fixes + '''
if [[ ${1:-} == --boot-firewall ]]; then ACTION=boot; shift; fi
parse_args "$@" || exit $?
if [[ "$DRY_RUN" == true ]]; then LOG_FILE=/dev/null; fi
main
exit $?
'''
base = base.replace('Docker兼容版 v2.0', '安全事务版 v2.1')
(project_dir.parent / 'runtime' / 'inition.sh').write_text(base)
print('assembled', len(base.splitlines()), 'lines')
