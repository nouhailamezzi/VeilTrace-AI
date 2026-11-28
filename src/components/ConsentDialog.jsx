import { useEffect, useRef, useState } from 'react'

function ConsentDialog({
  outboundSnapshot,
  contentFingerprint,
  destination,
  purpose,
  onApprove,
  onCancel,
}) {
  const dialogRef = useRef(null)
  const [reviewed, setReviewed] = useState(false)

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) {
      return undefined
    }
    if (!dialog.open) {
      if (typeof dialog.showModal === 'function') {
        dialog.showModal()
      } else {
        dialog.setAttribute('open', '')
      }
    }
    return () => {
      if (!dialog.open) {
        return
      }
      if (typeof dialog.close === 'function') {
        dialog.close()
      } else {
        dialog.removeAttribute('open')
      }
    }
  }, [])

  function handleCancel(event) {
    event.preventDefault()
    onCancel()
  }

  return (
    <dialog
      ref={dialogRef}
      className="consent-dialog"
      aria-labelledby="consent-dialog-title"
      aria-describedby="consent-dialog-description"
      onCancel={handleCancel}
    >
      <div className="consent-dialog-heading">
        <p className="section-eyebrow">EXPLICIT OUTBOUND APPROVAL</p>
        <h2 id="consent-dialog-title">Review before any cloud request</h2>
        <p id="consent-dialog-description">
          Approval is limited to this exact immutable snapshot. No content will
          be transmitted in this build because production cloud inference is
          disabled.
        </p>
      </div>

      <dl className="consent-details">
        <div>
          <dt>Destination</dt>
          <dd>{destination}</dd>
        </div>
        <div>
          <dt>Purpose</dt>
          <dd>{purpose}</dd>
        </div>
        <div>
          <dt>Content fingerprint</dt>
          <dd>
            <pre className="consent-fingerprint-value" tabIndex="0">
              {contentFingerprint}
            </pre>
          </dd>
        </div>
      </dl>

      <section className="consent-content" aria-labelledby="consent-content-title">
        <h3 id="consent-content-title">Exact final outbound content</h3>
        <pre tabIndex="0">
          {JSON.stringify(outboundSnapshot, null, 2)}
        </pre>
      </section>

      <label className="consent-approval">
        <input
          type="checkbox"
          checked={reviewed}
          onChange={(event) => setReviewed(event.currentTarget.checked)}
        />
        <span>
          I approve this exact content for the stated destination and purpose.
        </span>
      </label>

      <div className="consent-dialog-actions">
        <button className="button button-secondary" type="button" onClick={onCancel}>
          Cancel
        </button>
        <button
          className="button button-primary"
          type="button"
          disabled={!reviewed}
          onClick={onApprove}
        >
          Approve this snapshot
        </button>
      </div>
    </dialog>
  )
}

export default ConsentDialog
