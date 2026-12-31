---
layout: ../../layouts/Guide.astro
title: Webhooks and connected apps
description: Connect Slack, HubSpot and workflow tools. Verify webhook signatures and retry failed deliveries.
---

# Webhooks and connected apps

Open [Integrations](/app/integrations) and choose a destination. Give each connection a name that identifies the channel or workflow.

## Send events to a channel or workflow

- For Slack, paste the incoming webhook URL for a channel. Alerts include the event type and a link to Outhey. Lead details and message text stay in Outhey.
- For Zapier, select **Catch Hook** in Webhooks by Zapier. Copy its URL.
- For Make, copy the URL of a custom webhook.
- For n8n, set the Webhook node to POST. Activate the workflow and copy its production URL.
- For your own service, select **Webhook** and enter the HTTPS URL.

Choose a campaign or keep **All campaigns**. Select the events you need. For example, choose **Reply received** to start a workflow when a lead replies. **All events** also includes event types added later.

Select **Add connection**. Save the signing secret when Outhey shows it. You can replace a destination URL later. Outhey only shows the origin after you save it.

**Test** sends a sample to the destination. It can post to a real channel or start a workflow. Check the destination before you send the test.

## Verify a webhook

Your receiver needs the raw request body. Verify it before you parse the JSON. Use the full signing secret, including its prefix, as the UTF-8 key.

This example uses Node.js. Pass the request headers, the raw body as a Buffer and the signing secret to the function.

```js
import { createHmac, timingSafeEqual } from 'node:crypto'

function verify(headers, body, secret) {
  const timestamp = headers.get('Outhey-Timestamp')
  const signatures = headers.get('Outhey-Signature')
  if (!timestamp || !signatures || !/^\d+$/.test(timestamp)) return false
  const now = Math.floor(Date.now() / 1000)
  if (Math.abs(now - Number(timestamp)) > 300) return false

  const expected = createHmac('sha256', secret)
    .update(timestamp + '.')
    .update(body)
    .digest()

  return signatures.split(',').some((part) => {
    const match = /^v1=([0-9a-f]{64})$/.exec(part.trim())
    return match !== null && timingSafeEqual(expected, Buffer.from(match[1], 'hex'))
  })
}
```

A signed event contains `id`, `type`, `workspace_id` and `data`. Samples have `livemode: false`. Store the event ID with the work you queue. If a retry has the same ID, return a successful response without repeating the work.

`Outhey-Event-Id` stays the same across attempts. `Outhey-Delivery-Id` changes each time. Return an HTTP 2xx response after you store the event.

When you rotate the signing secret in Integrations, Outhey signs with both secrets for 24 hours. Install the new secret before that period ends.

## Check a failed delivery

Open **History**, select a status and expand an attempt. Check the response code and the request body. Fix the receiver before you select **Retry delivery**. A paused connection must be active before you retry.

## Sync HubSpot contacts

To send new and edited leads to HubSpot, choose **HubSpot** in Integrations. Enter a private app token with contact write access. Outhey matches contacts by email and sends the name, company and job title when available.

To fill empty fields from HubSpot, open [Leads](/app/leads) and select **Enrichment**. Connect a private app token with contact read access. Select leads or paste up to 500 addresses. Choose **Look up leads**, then **Refresh** to see the results.

The two directions have separate settings. Both skip suppressed leads. Lookups preserve existing field values and can reuse a cached result.

For social posts, open [Social](/app/social) and connect your ViceVox account.

## Sync one record with Pipedrive or Salesforce

Open Integrations. Select Pipedrive or Salesforce and enter the account URL.
Use a URL such as `https://team.pipedrive.com` or `https://team.my.salesforce.com`.
Enter an OAuth access token with API access to read and update the records you need.
Use **Replace token** when it expires.

1. Choose a contact or deal. Select **Pull into Outhey** to update the local record, or **Push** to update the CRM.
2. Select the Outhey record. Enter the numeric Pipedrive person or deal ID, or the Salesforce contact or opportunity ID. Copy all 15 or 18 characters of a Salesforce ID and keep the letter case.
3. Select **Preview changes**. Check the record names and each field. Confirm to apply the changes and save the ID link. If a record changed, preview it again.

Both records must exist. Contacts must have the same primary email. Outhey skips blank fields and copies deal amounts only when both records specify the same supported currency. Owners, stages and statuses stay in place.

Each transfer runs once. **Remove link** clears the saved ID without deleting either record.

## Send leads to Clay

Add a [webhook source](https://university.clay.com/docs/webhook-integration-guide) to your Clay table. In Integrations, open Clay and paste its webhook URL. If the source requires a token, enter it too. Outhey encrypts both values.

Select up to ten leads in Leads and click Clay. Check the fields for each contact before you choose **Send to Clay**. Each accepted request can add a row and start a workflow. If a transfer stops, check the rows already in Clay before you send more.

## Look up a company

Save your CompanyEnrich API token in Integrations. Select one lead with a company domain and click CompanyEnrich. Check the domain before choosing **Look up company**. Outhey sends only that domain. [CompanyEnrich charges one credit for a match](https://docs.companyenrich.com/docs/company-enrichment-api).

Review the company name, industry and website. **Apply changes** fills empty fields from the saved result. It makes no second lookup.

Both tools skip suppressed and deleted leads. Disconnecting a provider in Integrations leaves existing records in place.
