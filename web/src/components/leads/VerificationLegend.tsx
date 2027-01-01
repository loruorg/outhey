import { OPEN_RATE_NOTE, STATUS_ORDER, TONE_CLASS, policyFor } from './verification'

/**
 * What each verification status does at send time.
 *
 * A status column that shows a word and not its consequence teaches an operator
 * nothing: "risky" is only useful if you know it means the row is held out.
 * Rendered on demand from the reference band, so it costs the grid nothing.
 */
export default function VerificationLegend() {
  return (
    <div className="pt-4">
      <a href="/app/verification" className="secondary mb-4">
        Check an address or a list
      </a>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left">
          <thead>
            <tr className="record text-body-quiet">
              <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                Status
              </th>
              <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                When Outhey sends
              </th>
              <th scope="col" className="border-b border-stock-rule py-1.5 font-normal">
                Because
              </th>
            </tr>
          </thead>
          <tbody>
            {STATUS_ORDER.map((id) => {
              const policy = policyFor(id, null)
              return (
                <tr key={id} className="align-top">
                  <td className="border-b border-stock-rule py-2 pr-4 whitespace-nowrap">
                    <span className={`keyword ${TONE_CLASS[policy.tone]}`}>{policy.label}</span>
                  </td>
                  <td className="border-b border-stock-rule py-2 pr-4 text-body">{policy.atSendTime}</td>
                  <td className="border-b border-stock-rule py-2 text-body-quiet">{policy.because}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>

      <p className="measure mt-4 text-body-quiet">You can filter, export or check held leads again.</p>
      <p className="measure mt-3 text-body-quiet">{OPEN_RATE_NOTE}</p>
    </div>
  )
}
