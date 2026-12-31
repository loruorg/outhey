import { api } from '../../lib/session'
import { Editor, read, ContactPicker, OwnerPicker } from './Forms'
import { parseMoney } from './amount'
import type { Pipeline } from './api'

export function PipelineEditor({
  first,
  onClose,
  onCreate,
}: {
  first: boolean
  onClose: () => void
  onCreate: (row: Pipeline) => void
}) {
  return (
    <Editor
      title="New pipeline"
      submit="Create pipeline"
      onClose={onClose}
      onSave={async (data) => {
        const names = String(data.get('stages'))
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean)
        if (!names.length) throw new Error('Add at least one stage.')
        const stages = [
          ...names.map((name) => ({ name })),
          { name: 'Won', is_won: true, probability_pct: 100 },
          { name: 'Lost', is_lost: true },
        ]
        const created = await api<Pipeline>('crm/pipelines', {
          method: 'POST',
          body: JSON.stringify({
            name: read(data, 'name'),
            is_default: first,
            auto_create_deals: data.has('auto'),
            stages,
          }),
        })
        onCreate(created)
      }}
    >
      <label>
        Pipeline name
        <input required name="name" maxLength={120} />
      </label>
      <label>
        Open stages
        <textarea
          required
          name="stages"
          rows={4}
          defaultValue={'Replied\nDiscovery\nMeeting booked\nProposal'}
        />
      </label>
      <p>Use one line per stage. Won and Lost come last.</p>
      {first && (
        <label className="work-tick">
          <input type="checkbox" name="auto" />
          Create a deal when a reply shows clear interest.
        </label>
      )}
    </Editor>
  )
}

export function DealEditor({
  pipeline,
  leadId,
  onClose,
  onSave,
}: {
  pipeline: Pipeline
  leadId?: string
  onClose: () => void
  onSave: () => void
}) {
  return (
    <Editor
      title="New deal"
      submit="Add deal"
      onClose={onClose}
      onSave={async (data) => {
        const currency = read(data, 'currency') ?? 'usd'
        const value = parseMoney(read(data, 'amount') ?? '0', currency)
        await api('crm/deals', {
          method: 'POST',
          body: JSON.stringify({
            title: read(data, 'title'),
            stage_id: read(data, 'stage'),
            lead_id: read(data, 'lead_id'),
            pipeline_id: pipeline.id,
            value_amount: value,
            value_currency: currency,
            owner_user_id: read(data, 'owner'),
          }),
        })
        onSave()
      }}
    >
      <label>
        Deal name
        <input required name="title" maxLength={200} />
      </label>
      <ContactPicker leadId={leadId} />
      <div className="work-split">
        <label>
          Stage
          <select name="stage" defaultValue={pipeline.stages.find((stage) => stage.entry_stage)?.id}>
            {pipeline.stages
              .filter((stage) => !stage.is_won && !stage.is_lost)
              .map((stage) => (
                <option key={stage.id} value={stage.id}>
                  {stage.name}
                </option>
              ))}
          </select>
        </label>
        <OwnerPicker />
      </div>
      <div className="work-split">
        <label>
          Amount
          <input name="amount" inputMode="decimal" placeholder="0" />
        </label>
        <label>
          Currency
          <select name="currency" defaultValue="usd">
            {Intl.supportedValuesOf('currency').map((code) => (
              <option key={code} value={code.toLowerCase()}>
                {code}
              </option>
            ))}
          </select>
        </label>
      </div>
    </Editor>
  )
}
