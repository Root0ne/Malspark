### Security

- **Dependency security updates carried onto `dev`.** es-toolkit 1.54.0 fixes code injection through the options of its `template` function (CVE-2026-144776) and semver 7.8.6 and 6.3.2 a slow range parse (GHSA-rfgr-cjwv-66j6), in the console and the webcrack sidecar. vite 8.4.4 and cross-spawn 7.1.2 close advisories in packages that only build and test the console. Each version is the one Dependabot's security pull request against `main` chose; `main` gets them at the next promotion. No run changes.
