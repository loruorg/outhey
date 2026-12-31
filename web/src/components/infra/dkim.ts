const options = [
  { id: 'google_workspace', name: 'Google Workspace', selectors: 'google' },
  { id: 'microsoft_365', name: 'Microsoft 365', selectors: 'selector1, selector2' },
]

export function suggestions(preset: string) {
  const provider = options.find((choice) => choice.id === preset)
  return provider ? [provider] : options
}

export function readSelectors(input: string, domain: string) {
  const selectors = input.trim() ? input.split(',').map((value) => value.trim().toLowerCase()) : []
  let error = ''
  if (selectors.length > 8) {
    error = 'Use up to eight selectors.'
  } else if (selectors.some((name) => name.split('.').includes('_domainkey'))) {
    error = 'Enter only the part before ._domainkey.'
  } else if (
    selectors.some(
      (name) =>
        !/^[a-z0-9][a-z0-9._-]{0,62}$/.test(name) ||
        name.split('.').some((label) => !label || label.startsWith('-') || label.endsWith('-')) ||
        `${name}._domainkey.${domain}`.length > 253,
    )
  ) {
    error = 'Check each selector. Use up to 63 letters, numbers, hyphens, dots or underscores.'
  } else if (new Set(selectors).size !== selectors.length) {
    error = 'Enter each selector once.'
  }
  return { selectors, error }
}
