package reports

const htmlTemplate = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>WebGuard report — {{.Target.DisplayName}}</title>
  <style>
    :root { color-scheme: light; font-family: system-ui, sans-serif; color: #172033; background: #fff; }
    body { max-width: 1080px; margin: 0 auto; padding: 2rem; line-height: 1.5; }
    header, section { margin-bottom: 2rem; }
    h1, h2, h3 { line-height: 1.2; }
    .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(12rem, 1fr)); gap: 1rem; }
    .card { border: 1px solid #cbd2df; border-radius: .5rem; padding: 1rem; }
    .score { font-size: 2rem; font-weight: 700; }
    table { width: 100%; border-collapse: collapse; }
    th, td { border: 1px solid #cbd2df; padding: .5rem; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
    th { background: #f1f4f8; }
    .finding { border: 1px solid #cbd2df; border-radius: .5rem; padding: 1rem; margin: 0 0 1rem; break-inside: avoid; }
    .meta { color: #4c5870; }
    code { white-space: pre-wrap; overflow-wrap: anywhere; }
    .disclaimer { border-left: .25rem solid #68748a; padding-left: 1rem; }
    @media print {
      body { max-width: none; padding: 0; font-size: 10pt; }
      a { color: inherit; text-decoration: none; }
      .finding { break-inside: avoid; }
    }
  </style>
</head>
<body>
  <header>
    <p>WebGuard Auditor</p>
    <h1>Security configuration report</h1>
    <p><strong>{{.Target.DisplayName}}</strong><br>{{.Target.URL}}</p>
    <p class="meta">Scan {{.Scan.PublicID}} · started {{formatTime .Scan.StartedAt}} · generated {{formatTime .GeneratedAt}}</p>
  </header>

  <section aria-labelledby="executive-summary">
    <h2 id="executive-summary">Executive summary</h2>
    <div class="summary">
      <div class="card"><div class="score">{{score .Score}}</div><div>Observed posture score</div></div>
      <div class="card"><div class="score">{{len .Findings}}</div><div>Technical findings</div></div>
      <div class="card"><strong>{{.Target.Environment}}</strong><div>Target environment</div></div>
    </div>
    <p class="disclaimer">This report describes bounded observations made at one point in time. It is not proof that the target is secure and does not replace a risk-led security assessment.</p>
  </section>

  {{if .Score}}
  <section aria-labelledby="score-breakdown">
    <h2 id="score-breakdown">Score breakdown</h2>
    <table>
      <thead><tr><th>Category</th><th>Score</th></tr></thead>
      <tbody>{{range .Score.CategoryScores}}<tr><td>{{.Category}}</td><td>{{.Score}}/100</td></tr>{{end}}</tbody>
    </table>
  </section>
  {{end}}

  <section aria-labelledby="technical-findings">
    <h2 id="technical-findings">Technical findings</h2>
    {{if .Findings}}
      {{range .Findings}}
      <article class="finding">
        <h3>{{.Title}}</h3>
        <p class="meta">{{.Severity}} · {{.Confidence}} confidence · {{.RuleID}}@{{.RuleVersion}}</p>
        <p><strong>Affected URL:</strong> {{.AffectedURL}}</p>
        <p><strong>Evidence:</strong> <code>{{evidence .Evidence}}</code></p>
        <p><strong>Explanation:</strong> {{.Explanation}}</p>
        <p><strong>Impact:</strong> {{.Impact}}</p>
        <p><strong>Recommendation:</strong> {{.Remediation}}</p>
      </article>
      {{end}}
    {{else}}<p>No findings were recorded for this scan.</p>{{end}}
  </section>

  <section aria-labelledby="methodology">
    <h2 id="methodology">Methodology</h2>
    <p>{{.Methodology}}</p>
  </section>

  <section aria-labelledby="limitations">
    <h2 id="limitations">Limitations</h2>
    <ul>{{range .Limitations}}<li>{{.}}</li>{{end}}</ul>
  </section>
</body>
</html>`
