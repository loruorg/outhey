---
layout: ../../layouts/Guide.astro
title: Add and organize leads
description: Create a list, import a CSV file and check which leads can enter a campaign.
---

# Add and organize leads

Open [Leads](/app/leads). Select **New list**, enter a name and select **Create list**. You can use the list for a campaign or an import.

## Add a lead

Select **New lead**. Enter the email address, choose the list and complete the fields you plan to use in emails. Select **Add lead**. To correct a record, open its email address and select **Save changes** when you finish.

## Import a CSV file

1. Select **Import a file**, then **Choose a file**. Check the detected delimiter and the number of rows.
2. Under **Columns**, check the sample values for each column. Map the address column to `email`. You can save this mapping for later imports.
3. Choose the destination list and the fields to match against existing leads. Set the rules for addresses you want to hold back.
4. Select **Review import**. The preview does not change lead records.
5. Under **Review**, check which rows create or update leads and which rows are skipped. If you change a rule, review the import again.
6. Select **Save** with the number of leads. To take the import back, select **Undo this import** before the date on the page.

[Imports](/app/imports) shows earlier batches. Use [Verification](/app/verification) to check addresses before you enroll leads.

## Block addresses

Open [Leads](/app/leads) and select **Blocked**. Paste the addresses or domains, one per line. Outhey checks the list when it queues an email and again before it sends it.

If a person asked you to stop, keep **They asked to stop**. Nobody in the workspace can unblock that person. Unsubscribes, bounces and complaints get on the list by themselves.

## Add a list to a campaign

Open the campaign and choose **Audience**. Select your list, then **Enroll leads** and **Confirm enrollment**. Each request can process up to 5,000 matches. Split larger lists before you enroll them.

To remove a person from a campaign, search **Campaign leads**, select the person and choose **Remove selected**. This cancels pending messages for that campaign. It keeps the lead in the workspace.
