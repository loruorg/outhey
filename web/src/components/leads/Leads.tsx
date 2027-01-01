import { useState } from 'react'
import LeadsTable from './LeadsTable'
import Import from './Import'
import { QualityNav } from './QualityUi'

/**
 * The leads surface: the grid, and the import that feeds it.
 *
 * Import replaces the grid rather than opening over it. It is a task with four
 * sections and a balance sheet to read; a dialog would either be too small for
 * the sheet or large enough that the modal was pretending. Leaving it is one
 * click and the grid reloads with whatever the import wrote.
 */
export default function Leads() {
  const [importing, setImporting] = useState(false)
  // Remounting the grid on return is the cheapest correct refresh: the first
  // page is re-fetched with the current filter, and no stale row survives.
  const [generation, setGeneration] = useState(0)

  if (importing) {
    return (
      <Import
        onClose={() => {
          setImporting(false)
          setGeneration((value) => value + 1)
        }}
      />
    )
  }

  return (
    <>
      <QualityNav current="leads" />
      <LeadsTable key={generation} onImport={() => setImporting(true)} />
    </>
  )
}
