export function ToolLimitations() {
  return (
    <aside className="limitations" aria-labelledby="limitations-title">
      <h4 id="limitations-title">Tool limitations</h4>
      <ul>
        <li>
          Results describe only the bounded requests and configuration signals
          observed during this scan.
        </li>
        <li>
          A high posture score does not prove that the site is secure or free
          from application, business-logic, authentication, or dependency
          vulnerabilities.
        </li>
        <li>
          Route-specific, authenticated, browser-only, and time-varying behavior
          may not be represented.
        </li>
        <li>
          Certificate data is limited to leaf metadata exposed by the
          scanner&apos;s existing TLS connection attempt.
        </li>
        <li>Cookie summaries intentionally omit cookie values.</li>
      </ul>
    </aside>
  )
}
