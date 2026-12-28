# Third-party notices

Malspark's own licence ([LICENSE](LICENSE), [NOTICE](NOTICE)) does not cover the
parts of this repository that others publish. Each keeps its publisher's terms.
Packages, programs and rule sets that a build or `make external` fetches carry
their own licence files and are not listed here.

[REUSE.toml](REUSE.toml) states the same for tools that read the
[REUSE specification](https://reuse.software/), with the text of each licence in
[LICENSES](LICENSES).

| Part | Files | Copyright holder | Terms |
| :--- | :--- | :--- | :--- |
| MITRE ATT&CK | `data/attck_techniques.json`, `data/attck_valid_ids.json`, `data/attck_retired_ids.json`, `data/attck_technique_words.json` (words of the technique texts, no sentence), and the technique ids, names and definitions quoted or restated elsewhere, as in `data/attck_technique_cards.json` | © 2026 The MITRE Corporation | [LicenseRef-MITRE-ATTACK](LICENSES/LicenseRef-MITRE-ATTACK.txt): the [ATT&CK terms](#mitre-attck) |
| MABEL dataset | `data/attck_case_corpus_v1.json`, `data/family_fingerprints_mabel_v1.json`, both made from it | Copyright 2025 National Science Foundation AI Institute for Agent-based Cyber Threat Intelligence and Operation (ACTION) AI Institute | [MIT](#mabel) |
| scikit-learn's English stop words | `data/english_stopwords_v1.json` | Copyright (c) 2007-2024 The scikit-learn developers | BSD-3-Clause, printed in the file |
| Export names from Wine's `.spec` files | `data/windows_export_names_v1.json` | Copyright (c) 1993-2024 the Wine project authors | The names only, no code or comment; the `.spec` files are LGPL-2.1-or-later |
| IANA's list of top-level domains | `data/tlds-alpha-by-domain.list`, `scripts/benchmark/tlds.list` | Internet Assigned Numbers Authority (IANA) <https://www.iana.org/> | [LicenseRef-IANA-TLD-List](LICENSES/LicenseRef-IANA-TLD-List.txt): IANA states no licence for the list |
| Contributor Covenant 2.1 | `CODE_OF_CONDUCT.md`, adapted from it | Copyright Organization for Ethical Source <https://www.contributor-covenant.org/> | [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/), the licence of its [repository](https://github.com/EthicalSource/contributor_covenant) when version 2.1 was published |
| Inter | `apps/web/src/app/fonts/` | Copyright (c) 2016 The Inter Project Authors (https://github.com/rsms/inter) | OFL-1.1 (SIL Open Font License), in `OFL.txt` |
| Next.js's starter files | `apps/web/postcss.config.mjs`, and `apps/web/.gitignore`, `apps/web/tsconfig.json`, adapted from them | Copyright (c) 2025 Vercel, Inc. | [MIT](#nextjs) |
| Alembic's migration templates | `apps/api/alembic/script.py.mako`, and `apps/api/alembic/env.py`, `apps/api/alembic.ini`, adapted from them | Copyright 2009-2026 Michael Bayer | [MIT](#alembic) |
| ghidra-mcp | `scripts/dev/patches/ghidra-mcp-v5.6.0.patch`, `tests/fixtures/tools/ghidra_mcp_schema.json`, the Ghidra tools in `tests/fixtures/tools/reverser_ghidra_tool_definitions.json` | Copyright 2025-2026 Ben Ethington and Ghidra MCP Server contributors<br>Copyright LaurieWired (https://github.com/LaurieWired/GhidraMCP) | [Apache-2.0](#ghidra-mcp) |
| radare2-mcp | `tests/fixtures/tools/r2mcp_tool_definitions.json` | Copyright (c) 2024 dnakov | [MIT](#radare2-mcp) |
| virustotal-mcp's tool listing | `tests/fixtures/virustotal_listing.json`, `tests/fixtures/golden/mcp_tools/virustotal.json`, the `virustotal` part of `tests/fixtures/mcp_schema_corpus/schemas.json` and `tests/fixtures/mcp_schema_corpus/offered_on_dev.json`, the VirusTotal tools in `tests/fixtures/tools/reverser_ghidra_tool_definitions.json` | Copyright (c) 2026 vt-mcp contributors | [Apache-2.0](#virustotal-mcp) |
| Excerpts of Triage sandbox results | Quoted or restated in the records of runs: `apps/docs/content/docs/benchmark/index.mdx`, `apps/docs/content/docs/concepts/report.mdx`, `apps/docs/public/assets/benchmark/evidence-bundle.html`, `apps/docs/public/assets/benchmark/evidence-bundle.json`, `apps/docs/public/assets/benchmark/evidence.json`, `apps/docs/public/assets/benchmark/report.html`, `apps/docs/public/assets/benchmark/report.md`, `apps/web/e2e/conversation-evidence.json`, `apps/web/e2e/conversation-run.json`, `apps/web/src/components/analysis/__tests__/storedRunShapes.ts`, `docs/assets/readme/evidence-analyst-discussion.webp`, `tests/fixtures/claims/blank_line_separated_final_isr.txt`, `tests/fixtures/claims/blank_line_separated_revision.txt`, `tests/fixtures/claims/claims_in_force_and_composed_body.json`, `tests/fixtures/claims/every_answer_of_one_run.json`, `tests/fixtures/claims/revision_with_full_stop_confidences.txt`, `tests/fixtures/limitation_inventory/haiku10.json`, `tests/fixtures/limitation_inventory/haiku11.json`, `tests/fixtures/limitation_inventory/haiku12.json`, `tests/fixtures/limitation_inventory/haiku13.json`, `tests/fixtures/limitation_inventory/haiku8.json`, `tests/fixtures/limitation_inventory/hk14-ref-haiku.json`, `tests/fixtures/reporting/stored_report_redacted.json` | Copyright Recorded Future, Inc. and its affiliates <https://www.recordedfuture.com/> | [LicenseRef-Triage-Results](LICENSES/LicenseRef-Triage-Results.txt): Triage's [terms of use](https://www.recordedfuture.com/legal/terms-of-use); the rest of each file is Malspark's |
| Excerpts of VirusTotal's results | Quoted or restated in the records of runs: `apps/docs/content/docs/benchmark/index.mdx`, `apps/docs/public/assets/benchmark/evidence-bundle.html`, `apps/docs/public/assets/benchmark/evidence-bundle.json`, `apps/docs/public/assets/benchmark/evidence.json`, `apps/docs/public/assets/benchmark/report.html`, `apps/docs/public/assets/benchmark/report.md`, `apps/web/e2e/conversation-evidence.json`, `apps/web/e2e/conversation-run.json`, `docs/assets/readme/analysis-overview.webp`, `tests/fixtures/benchmark/scored-quotes-haiku6-haiku7.json`, `tests/fixtures/claims/blank_line_separated_final_isr.txt`, `tests/fixtures/claims/blank_line_separated_revision.txt`, `tests/fixtures/claims/claims_in_force_and_composed_body.json`, `tests/fixtures/claims/every_answer_of_one_run.json`, `tests/fixtures/claims/revision_with_full_stop_confidences.txt`, `tests/fixtures/reporting/stored_report_redacted.json` | VirusTotal <https://www.virustotal.com/> | [LicenseRef-VirusTotal-Results](LICENSES/LicenseRef-VirusTotal-Results.txt): VirusTotal's [terms of service](https://docs.virustotal.com/docs/terms-of-service); no licence that lets others pass the results on was found; the rest of each file is Malspark's |
| Chat template of Qwen3.6-35B-A3B | `tests/fixtures/qwen3_chat_template.jinja` | Copyright 2026 Alibaba Cloud | [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) |

## MITRE ATT&CK

```text
License
-------
The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

Disclaimers
-----------
MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part
of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover
full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or
variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE
ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT
THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
FITNESS FOR A PARTICULAR PURPOSE.
```

## MABEL

MABEL: Malware Analysis Benchmark for Artificial Intelligence and Machine
Learning, <https://github.com/action-ai-institute/MABEL-dataset>.

```text
The MIT License

Copyright 2025 National Science Foundation AI Institute for Agent-based Cyber
Threat Intelligence and Operation (ACTION) AI Institute

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software, dataset, and associated documentation files (the
“Software”), to deal in the Software without restriction, including without
limitation the rights to use, copy, modify, merge, publish, distribute,
sublicense, and/or sell copies of the Software, and to permit persons to whom
the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## ghidra-mcp

<https://github.com/bethington/ghidra-mcp>, under the
[Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). The patch
changes two of its files and says how. Its notice:

```text
Ghidra MCP Server
Copyright 2025-2026 Ben Ethington and Ghidra MCP Server contributors

This product was originally derived from the GhidraMCP project by
LaurieWired (https://github.com/LaurieWired/GhidraMCP), licensed
under the Apache License, Version 2.0. The current project has
since been substantially rewritten and extended; LaurieWired retains
copyright over any portions of the original work that remain.

Acknowledgments to all listed contributors in README.md.
```

## radare2-mcp

<https://github.com/radareorg/radare2-mcp>.

```text
MIT License

Copyright (c) 2024 dnakov

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## virustotal-mcp

<https://github.com/VirusTotal/virustotal-mcp>, under the
[Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). The copies
hold the names, descriptions and arguments of its tools, some of them shortened.
Its notice:

```text
vt-mcp
Copyright (c) 2026 vt-mcp contributors

This release is licensed under the Apache License, Version 2.0.

Versions up to and including 0.8.0 were released under the MIT License.
LICENSES/MIT.txt preserves the original copyright and permission notice for
pre-existing material carried forward from those versions. It does not offer
new contributions under an alternative MIT license.

Dependencies are distributed separately under their respective licenses.
```

## Next.js

<https://github.com/vercel/next.js>, Copyright (c) 2025 Vercel, Inc., under the
MIT License; its text is the one printed under [radare2-mcp](#radare2-mcp).

## Alembic

<https://github.com/sqlalchemy/alembic>, Copyright 2009-2026 Michael Bayer,
under the MIT License; its text is the one printed under
[radare2-mcp](#radare2-mcp).
