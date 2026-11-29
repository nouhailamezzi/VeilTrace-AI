import { useEffect, useRef, useState } from 'react'

function ConsentDialog({
  outboundSnapshot,
  contentFingerprint,
  nvdQuery,
  localReview = false,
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
      }
      // A detached dialog may retain the attribute after native close().
      if (dialog.open) dialog.removeAttribute('open')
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
        <p className="section-eyebrow">{localReview ? 'LOCAL REVIEW' : 'EXPLICIT OUTBOUND APPROVAL'}</p>
        <h2 id="consent-dialog-title">
          {localReview ? 'Review on this device' : nvdQuery ? 'Review NVD lookup' : 'Review before any cloud request'}
        </h2>
        <p id="consent-dialog-description">
          {localReview
            ? 'Confirming this review keeps the content on this device. AI Investigator requires fresh approval before a cloud request.'
            : nvdQuery
            ? 'Only this public CVE identifier is sent. No raw logs or incident details are transmitted.'
            : 'Approval is limited to this exact immutable snapshot for one hybrid inference request (preferring on-device, with cloud fallback if unavailable). Cancelling after dispatch cannot retract data already transmitted.'}
        </p>
      </div>

      {!localReview && <dl className="consent-details">
        <div>
          <dt>Destination</dt>
          <dd>{destination}</dd>
        </div>
        <div>
          <dt>Purpose</dt>
          <dd>{purpose}</dd>
        </div>
        {nvdQuery ? (
          <>
            <div><dt>Public CVE identifier</dt><dd>{nvdQuery.cveId}</dd></div>
            <div><dt>Exact outbound request</dt><dd><code>{nvdQuery.method} {nvdQuery.url}</code></dd></div>
          </>
        ) : (
          <div>
            <dt>Content fingerprint</dt>
            <dd>
              <pre className="consent-fingerprint-value" tabIndex="0">
                {contentFingerprint}
              </pre>
            </dd>
          </div>
        )}
      </dl>}

      {!nvdQuery && (
        <section className="consent-content" aria-labelledby="consent-content-title">
          <h3 id="consent-content-title">Exact final outbound content</h3>
          <pre tabIndex="0">{JSON.stringify(outboundSnapshot, null, 2)}</pre>
        </section>
      )}

      <label className="consent-approval">
        <input
          type="checkbox"
          checked={reviewed}
          onChange={(event) => setReviewed(event.currentTarget.checked)}
        />
        <span>
          {localReview
            ? 'I reviewed the exact content shown here.'
            : nvdQuery
            ? 'I approve this exact NVD request.'
            : 'I approve this exact content for the stated destination and purpose.'}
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
          {localReview ? 'Confirm review' : nvdQuery ? 'Approve NVD lookup' : 'Approve this snapshot'}
        </button>
      </div>
    </dialog>
  )
}

export default ConsentDialog
