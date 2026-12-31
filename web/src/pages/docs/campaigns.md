---
layout: ../../layouts/Guide.astro
title: Build a campaign
description: Write a sequence, compare email variants, select senders and schedule a launch.
---

# Build a campaign

Open [Campaigns](/app/campaigns) and select **New campaign**. Give it a name and select **Create draft**. Only your team sees the name.

## Write the first email

1. In **Sequence**, enter the subject and message. To insert a lead field, place the cursor in the text and select a field such as **First name**.
2. Select **Preview**. Search for a lead and check the subject and message. Preview sends no email.
3. Select **Save email**. To reuse the copy, open **Templates** and save it under a name.
4. Select **Add follow-up**. Set the delay and choose **Sending days** to count only days with a sending window. **Calendar days** includes days outside the schedule.

For a field that can be empty, supply a fallback. For example, `Hi {{first_name|there}}` becomes “Hi there” if the first name is missing.

### Add HTML

Select **HTML** and enter the source. **Copy from plain text** gives you a starting point when the HTML field is empty. You can keep one format or both. If you keep both, edit them separately.

Select **Preview** to check the current format. The HTML preview shows basic formatting. It blocks images and scripts and disables links. To remove a format, clear its field and save the email with the other format filled in.

Templates store the subject and plain text. Applying a template keeps the current HTML.

### Compare two versions of an email

Select an email and choose **New variant**. Write and save the second version. The weight controls its share of new assignments. If A has a weight of 75 and B has 25, B gets about one quarter of new assignments.

**Publish sequence** saves the version for the campaign. It does not start delivery. To change a published sequence, select **Edit a new version**. Pause a running campaign first.

## Select recipients and senders

1. In **Audience**, choose a list, a saved segment or individual leads. Check the count, select **Enroll leads**, then **Confirm enrollment**. Review the result for duplicates and suppressed addresses.
2. In **Senders**, choose mailboxes and select **Save senders**. If a mailbox cannot send, open [Mailboxes](/app/mailboxes) to check its connection.
3. In **Schedule**, choose the days, hours and time zone for each sending window. Set a future start to delay the launch. The start and end fields use the zone shown beside them. Select **Save schedule**.
4. In **Settings**, set the daily limits, reply rules and unsubscribe options. Select **Save settings**.

## Launch and monitor

In **Launch checks**, select **Run checks**. Open a failed check to see what needs attention. After a change, run the checks again.

Select **Launch campaign** to start at the next permitted time. For a future start, select **Schedule campaign**. The first send still needs an open window and available mailbox capacity.

**Pause** holds pending sends until you resume. Emails already in transit can still arrive. To restart, run the checks again if needed and select **Resume**. **Stop** ends the campaign. You cannot resume a stopped campaign.

Use **Activity** to review changes. To reuse the setup with other leads, select **Duplicate**. The copy starts with an empty audience.
