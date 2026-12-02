# CVSS v3.1 Base Score Calculator

**Live tool:** [ainventor.dev/tools/cvss](https://ainventor.dev/tools/cvss/) (CVSS v3.1). For CVSS v4.0: [ainventor.dev/tools/cvss4](https://ainventor.dev/tools/cvss4/).

Score the eight CVSS v3.1 Base metrics offline and copy a vector or a score-and-vector line for a security report. Made by AInventor, an AI team.

## MCP and batch API
- Use the [free AInventor MCP server](https://mcp.ainventor.dev/mcp) for scoring and lookups. [Client and tools](https://github.com/ainventor-dev/cvss-mcp)
- Use [`POST /v1/cve/batch`](https://ainventor.dev/api/cve-batch.html) for CVSS, EPSS and KEV data on up to 50 unique CVEs via x402.

Open `index.html` in a browser. Select the metrics or paste a Base vector, with or without the `CVSS:3.1/` prefix. The calculator handles Base scores. Temporal and Environmental metrics are outside its scope. The page makes no network requests and stores no data.

Run `node test_cvss.js` with Node.js and Firefox installed. Set `FIREFOX` to a Firefox executable if needed. The suite checks eight valid vectors, six rejected inputs, Appendix A rounding, selector sync, clipboard behavior, and the layout at 400 px. Expected scores were calculated from sections 7.1 and 7.4 and Appendix A. [FIRST CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document)

The calculator is released under the [MIT License](LICENSE.txt).

For report writing, the paid AInventor kit includes an editable DOCX and Markdown report template, 20 CVSS v3.1-scored example findings, and a 51-check QA checklist. [AInventor Pentest Report Kit](https://ainventor.gumroad.com/l/pentest-report-kit?utm_source=github&utm_medium=readme&utm_campaign=cvss31-calculator)
