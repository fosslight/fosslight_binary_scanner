# Changelog

## v5.1.36 (12/11/2026)
## Changes
## 🔧 Maintenance

- Revert "fix(ci): use github.token for release workflows" @soimkim (#227)
- fix(ci): use github.token for release workflows @soimkim (#226)

---

## v5.1.35 (28/10/2026)
## Changes
## 🔧 Maintenance

- fix(SPDX): improve cross-platform output and data handling @JustinWonjaePark (#225)

---

## v5.1.34 (15/10/2026)
## Changes
## 🔧 Maintenance

- fix(binary): isolate temp output cleanup by timestamp @bjk7119 (#223)

---

## v5.1.33 (01/10/2026)
## Changes
## 🔧 Maintenance

- fix(binary): omit download location for sha-1 misses @bjk7119 (#224)
- Fall back to jar metadata after central timeout @bjk7119 (#221)

---

## v5.1.32 (17/09/2026)
## Changes
## 🚀 Features

- fix(cyclonedx): update binary metadata and TLSH properties @JustinWonjaePark (#222)

## 🐛 Hotfixes

- refactor(exclude): own EXCLUDE_FILENAME_BINARY in binary scanner @soimkim (#216)

## 🔧 Maintenance

- Classify damaged archives with python-magic @bjk7119 (#218)
- Improve central lookup and license handling @bjk7119 (#217)

---

## v5.1.31 (31/08/2026)
## Changes
## 🐛 Hotfixes

- Use os trust store for https kb @soimkim (#215)
- Keep download location when central search api times out @bjk7119 (#213)

---

## v5.1.30 (02/08/2026)
## Changes
## 🚀 Features

- Replace Binary DB direct access with ldb_service API @soimkim (#212)

---

## v5.1.29 (16/07/2026)
## Changes
## 🐛 Hotfixes

- Use POSIX path separators in binary report paths on Windows @soimkim (#211)

---

## v5.1.28 (09/07/2026)
## Changes
## 🔧 Maintenance

- Unify running time output in cover sheet and logs @bjk7119 (#209)
- Migrate to REUSE.toml and update GitHub Actions and flake8 directly instead of pytest-flake8 @woocheol-lge (#210)

---

## v5.1.27 (11/06/2026)
## Changes
## 🐛 Hotfixes

- Prevent duplicate oss entries when jars share checksum @bjk7119 (#208)

## 🔧 Maintenance

- Separate compressed file list for simple mode @bjk7119 (#205)
- Modify output file path log @bjk7119 (#207)

---

## v5.1.26 (28/05/2026)
## Changes

## Chores
- Check to present log file and temp directory (#206)

---

## v5.1.25 (20/05/2026)
## Changes
## 🐛 Hotfixes

Removed the Vulnerability Link column from binary analysis output. (#204)

## 🔧 Maintenance

- Replaced dependency-check workflow with direct JAR introspection and optional repository lookups for OSS/license data. (#204)
- Simplified binary analysis and data merging to rely on JAR-derived results. (#204)

## Chores

- Added a .gitignore to exclude environment and common build/test artifacts. (#204)
- Removed bundled third‑party dependency-check artifacts and updated licensing metadata. (#204)
---

## v5.1.24 (17/04/2026)
## Changes
## 🐛 Hotfixes

- Fix source files incorrectly included in binary results on Windows exe @bjk7119 (#200)

## 🔧 Maintenance

- Fix binaryornot to 0.4.4 in pyproject.toml @bjk7119 (#203)
- Add scanner version log at startup @woocheol-lge (#201)
- Remove 'data' from _REMOVE_FILE_COMMAND_RESULT @bjk7119 (#199)
- Hide simple mode from help message and CLI option @bjk7119 (#197)
- Correct command name from fosslight_bin to fosslight_binary @bjk7119 (#198)

---

## v5.1.23 (03/04/2026)
## Changes
## 🔧 Maintenance

- feat(log_file): move log file from temp dir to final output dir befor… @bjk7119 (#194)
- Migrate from setup.py to pyproject.toml @bjk7119 (#196)

---

## v5.1.22 (31/03/2026)
## Changes
## 🔧 Maintenance

- Allow bypassing _REMOVE_FILE_COMMAND_RESULT in check_binary @soimkim (#193)
- chore(help msg): Update user guide url @bjk7119 (#191)

---

## v5.1.21 (12/03/2026)
## Changes
## 🔧 Maintenance

- chore(pr-template): Remove "Type of change" section @woocheol-lge (#190)
- fix(tox): Add fixed chardet ver. at requirements-dev.txt @bjk7119 (#189)
- Fix tox error @bjk7119 (#181)
- Add initial coderabbit configuration @soimkim (#178)

---

## v5.1.20 (05/02/2026)
## Changes
## 🔧 Maintenance

- Exclude specific ext. file using FL Util @bjk7119 (#176)

---

## v5.1.19 (02/02/2026)
## Changes
## 🔧 Maintenance

- Update help message @bjk7119 (#175)

---

## v5.1.18 (27/01/2026)
## Changes
## 🔧 Maintenance

- Use hidden dir for intermeditate to fix scan count @bjk7119 (#174)

---

## v5.1.17 (23/01/2026)
## Changes
## 🔧 Maintenance

- Remove unnecessary abspath @bjk7119 (#173)
- Replace default exclusion to FL_Util @soimkim (#172)

---

## v5.1.16 (16/01/2026)
## Changes
## 🔧 Maintenance

- Add function for getting excluded path @bjk7119 (#171)
- Fix yarn.lock detection issue @bjk7119 (#170)

---

## v5.1.15 (24/12/2025)
## Changes
## 🔧 Maintenance

- Update supported format @dd-jy (#169)

---

## v5.1.14 (28/11/2025)
## Changes
## 🔧 Maintenance

- Improve Java version detection logic @bjk7119 (#168)

---

## v5.1.13 (26/11/2025)
## Changes
## 🔧 Maintenance

- Use double quotes for -e option @bjk7119 (#167)
- Skip jar analysis when Java <11 @bjk7119 (#166)

---

## v5.1.12 (04/11/2025)
## Changes
## 🔧 Maintenance

- Add dependency-check license to 3rd party lic. @bjk7119 (#165)
- Modify to upload release assets @bjk7119 (#164)

---

## v5.1.11 (03/11/2025)
## Changes
## 🔧 Maintenance

- Additional Modify publish-release.yml to release in PYPI @bjk7119 (#161)
- Modify publish-release.yml to release in PYPI @bjk7119 (#160)
- Add dependency-check script file @bjk7119 (#158)

---

## v5.1.10 (22/10/2025)
## Changes
## 🔧 Maintenance

- Use Dependency-check v12.1.7 to analyze .jar @bjk7119 (#156)
- Add network and DB connection status logging @bjk7119 (#154)

---

## v5.1.9 (21/08/2025)
## Changes
## 🚀 Features

- Exclude package dirs with directory name @dd-jy (#153)

## 🔧 Maintenance

- Copy OSS info for same checksum file @bjk7119 (#149)
- Exclude cases with only oss_ver in jar analysis @bjk7119 (#152)

---

## v5.1.8 (17/07/2025)
## Changes
## 🐛 Hotfixes

- Remove SQL injection vulnerability @bjk7119 (#150)

## 🔧 Maintenance

- Change the minimum Python version to 3.10 @bjk7119 (#151)
- Remove the duplicated comment @bjk7119 (#146)
- Fix workflow waring message @bjk7119 (#145)

---

## v5.1.7 (25/05/2025)
## Changes
## 🔧 Maintenance

- Modify when exceeding the max. url length @bjk7119 (#144)
