import { useState, type FormEvent } from 'react'
import { APIError, createTarget } from '../../api/client'
import type { Target } from '../../types/target'

interface TargetFormProps {
  onCreated: (target: Target) => void
}

export function TargetForm({ onCreated }: TargetFormProps) {
  const [displayName, setDisplayName] = useState('')
  const [url, setUrl] = useState('')
  const [environment, setEnvironment] = useState('production')
  const [owner, setOwner] = useState('')
  const [authorised, setAuthorised] = useState(false)
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const validationMessage = validateTarget(
      displayName,
      url,
      environment,
      authorised,
    )
    if (validationMessage) {
      setError(validationMessage)
      return
    }

    setSubmitting(true)
    setError('')
    try {
      const created = await createTarget({
        displayName: displayName.trim(),
        url,
        environment: environment.trim(),
        ...(owner.trim() ? { owner: owner.trim() } : {}),
        authorisationConfirmed: authorised,
      })
      onCreated(created)
      setDisplayName('')
      setUrl('')
      setOwner('')
      setAuthorised(false)
    } catch (requestError) {
      setError(
        requestError instanceof APIError
          ? requestError.message
          : 'The target could not be registered',
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <form className="target-form" onSubmit={handleSubmit} noValidate>
      <div className="section-heading">
        <div>
          <p className="eyebrow">Authorised scope</p>
          <h2>Register a target</h2>
        </div>
        <p>Syntax is checked now. No connection or DNS lookup is performed.</p>
      </div>

      {error ? (
        <div className="form-error" role="alert">
          {error}
        </div>
      ) : null}

      <div className="field-grid">
        <label>
          Display name
          <input
            name="displayName"
            value={displayName}
            maxLength={200}
            onChange={(event) => setDisplayName(event.target.value)}
            required
          />
        </label>
        <label>
          Environment
          <input
            name="environment"
            value={environment}
            maxLength={50}
            onChange={(event) => setEnvironment(event.target.value)}
            required
          />
        </label>
        <label className="field-wide">
          Target URL
          <input
            name="url"
            type="url"
            value={url}
            maxLength={2048}
            placeholder="https://example.com"
            onChange={(event) => setUrl(event.target.value)}
            required
          />
        </label>
        <label className="field-wide">
          Owner <span className="optional">(optional)</span>
          <input
            name="owner"
            value={owner}
            maxLength={200}
            onChange={(event) => setOwner(event.target.value)}
          />
        </label>
      </div>

      <label className="authorisation-check">
        <input
          name="authorisationConfirmed"
          type="checkbox"
          checked={authorised}
          onChange={(event) => setAuthorised(event.target.checked)}
        />
        <span>
          I confirm that I own this target or have explicit permission to assess
          it.
        </span>
      </label>

      <button type="submit" disabled={submitting}>
        {submitting ? 'Registering…' : 'Register target'}
      </button>
    </form>
  )
}

function validateTarget(
  displayName: string,
  rawUrl: string,
  environment: string,
  authorised: boolean,
): string {
  if (!displayName.trim() || !environment.trim() || !rawUrl) {
    return 'Display name, environment, and target URL are required'
  }
  if (!authorised) {
    return 'You must confirm that you are authorised to assess this target'
  }
  if (
    rawUrl.length > 2048 ||
    Array.from(rawUrl).some((character) => {
      const code = character.charCodeAt(0)
      return code <= 31 || code === 127
    })
  ) {
    return 'Enter a valid HTTP or HTTPS URL'
  }
  try {
    const parsed = new URL(rawUrl)
    if (
      (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
      !parsed.hostname ||
      parsed.username ||
      parsed.password
    ) {
      return 'Enter a valid HTTP or HTTPS URL without credentials'
    }
  } catch {
    return 'Enter a valid HTTP or HTTPS URL'
  }
  return ''
}
