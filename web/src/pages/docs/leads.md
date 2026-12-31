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
2. Under **Map**, check the sample values for each column. Map the address column to `email`. You can save this mapping for later imports.
3. Choose the destination list and the fields to match against existing leads. Set the rules for addresses you want to hold back.
4. Select **Stage the file and show me the balance**. Staging gives you a preview. It does not change lead records.
5. Under **Review**, check which rows will create or update leads and which rows will be skipped. If you change a rule, select **Re-stage with these settings**.
6. Select **Write** with the displayed lead count. Review the result. When a reversal is available, the page shows its deadline and **Revert this import**.

[Imports](/app/imports) shows earlier batches. Use [Verification](/app/verification) to check addresses before you enroll leads.

## Add a list to a campaign

Open the campaign and choose **Audience**. Select your list, then **Enroll leads** and **Confirm enrollment**. Each request can process up to 5,000 matches. Split larger lists before you enroll them.

To remove a person from a campaign, search **Campaign leads**, select the person and choose **Remove selected**. This cancels pending messages for that campaign. It keeps the lead in the workspace.
