---
layout: ../../layouts/Guide.astro
title: Find contacts with Apollo
description: Connect a workspace key, search for people and import selected work emails into Leads.
---

# Find contacts with Apollo

Open [Discover](/app/discover). A workspace owner or administrator can connect an Apollo key. The same setup works on a [self-hosted server](/docs/self-host) with encryption configured.

## Connect Apollo

1. In [Apollo](https://developer.apollo.io/), create a key with [People Search](https://docs.apollo.io/reference/people-api-search) access. For work email lookups, also allow [People Enrichment](https://docs.apollo.io/reference/people-enrichment).
2. Paste the key into **Apollo API key** and select **Save key**. Outhey encrypts it on the server.
3. Enter a job title, location or company domain. Select **Search Apollo** to check access. If Apollo refuses the search, check your plan and key permissions.

To change the key, open **Apollo settings**. **Disconnect** removes access for this workspace. Imported leads stay in Outhey.

## Choose contacts

Search shows partial names, roles and companies. Clear **Only emails Apollo marks as verified** to include more results.

1. Select **Reveal email** for one person. Select **Use Apollo credits** to authorize the lookup. Apollo can charge for contact details even if it returns no work email. Outhey does not request personal emails or phone numbers.
2. Open **Revealed** to review results from your searches on this page. Select the addresses you want. Import them before you leave or refresh the page.
3. Choose a destination list or keep **No list**. Select **Import selected**. Outhey skips existing and suppressed addresses. It leaves existing records and list memberships unchanged.

Open [Leads](/app/leads) to review the imported contacts. Importing a lead does not enroll it in a campaign or send mail.
