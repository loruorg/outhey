---
layout: ../../layouts/Guide.astro
title: API access
description: Create a workspace key, read the first page of leads and retry requests safely.
---

# API access

Use the API on your Outhey server. The base path is `/api/v1`. The [OpenAPI document](/api/v1/openapi.json) lists each route, request body and response.

## Create a key

1. Open [Integrations](/app/integrations). Select **API keys** and then **New API key**.
2. Name the app that will use the key. Set an expiration time and any allowed IP addresses or CIDR ranges.
3. Select only the permissions the app needs. For the example below, select `leads:read`.
4. Select **Create key**. Copy the key to your server’s secret store before you close the window.

Live and test keys use the same workspace data. Use a separate workspace if you need to test changes.

## Read leads

This example runs on a server with Node.js. Pass your Outhey origin and the key from your secret store into the function. Keep the key out of browser code, URLs and logs.

```js
async function countLeads(origin, key) {
  const url = new URL('/api/v1/leads', origin)
  url.searchParams.set('limit', '100')
  let count = 0

  while (true) {
    const response = await fetch(url, {
      headers: { Authorization: 'Bearer ' + key },
      redirect: 'error',
    })
    if (!response.ok) throw new Error('Outhey returned HTTP ' + response.status)
    const page = await response.json()
    count += page.data.length
    if (!page.next_cursor) return count
    url.searchParams.set('cursor', page.next_cursor)
  }
}
```

A workspace key selects its own workspace. If your key covers a group, send the target workspace ID in `X-Workspace-Id`. Send only the bearer key on these requests. A session cookie and a bearer key together cause an authentication error.

Keep the same filters and sort order on each page. Start again without a cursor if you change the query.

## Write data and retry requests

Send JSON with `Content-Type: application/json`. On routes that accept `Idempotency-Key`, generate a fresh UUID for each operation. If the connection drops, send the same body and key again. A different body with the same key can cause an HTTP 409 response.

If the API returns HTTP 401, check the key and its expiration. For HTTP 403, check the workspace, permissions and IP restrictions. For HTTP 422, check the field errors in the response.

## Replace or revoke a key

Select **Rotate** to replace a key during a planned change. The old key still works for one hour. Update the app and test a read with the new key.

If a key leaks, select **Revoke** immediately. Issue a new key for the app.

For event notifications, see [Webhooks and connected apps](/docs/integrations).
