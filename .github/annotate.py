# SPDX-License-Identifier: GPL-2.0-only
"""Turn unittest's failure blocks into GitHub annotations, so they can be read without the run's logs."""

import re
import sys

text = open(sys.argv[1], encoding='utf-8', errors='replace').read().replace('\r', '')
for block in re.split(r'(?m)^=+$', text)[1:]:
    title, _, body = block.strip().partition('\n')
    body = body.lstrip('-\n').split('\n' + '-' * 70, 1)[0].strip()[-3500:]
    body = body.replace('%', '%25').replace('\n', '%0A')
    print(f'::error title={title.replace(",", ";").replace(":", " ")}::{body}')
