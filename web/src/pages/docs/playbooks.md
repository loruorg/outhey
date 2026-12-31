---
layout: ../../layouts/Guide.astro
title: Set up reply playbooks
description: Create and test automation rules that assign conversations and suggest replies.
---

# Set up reply playbooks

Open [Automations](/app/automations). A rule starts paused. You can test it with a sample before it affects the inbox.

## Route a reply to a teammate

1. In **Rules**, select **New rule** or choose a template. Give the rule a name.
2. Under **Run when**, choose **A lead replies**. Automatic replies and unsubscribe requests have separate triggers.
3. Add a condition. For example, set **Reply text** to **contains** and enter `pricing`. For multiple conditions, choose **Match all** or **Match any**.
4. Add **Assign conversation** and select a teammate. Add **Create task** if that person needs a deadline.
5. Choose what happens if the conditions do not match. Leave that branch empty to make no change.
6. Select **Test**, enter a sample reply and select **Run test**. Check the actions. Test a second reply without the word `pricing` to check the other branch.
7. Change **Paused** to **Active** and select **Save rule**.

The test changes no records. An active rule acts on new messages. The reply text check skips quoted text.

## Suggest a reply

Add **Suggest reply** to a rule for lead replies. The suggestion appears in the conversation notes. In [Inbox](/app/inbox), select **Use this draft**, review the message and choose **Send** or **Send later**. The rule cannot send the reply.

Use **Stop follow-ups** when a matching reply should end the sequence for that lead.

## Send reply events to another app

In the rule editor, select **Open integrations**. [Integrations](/app/integrations) opens in a new tab so you can keep editing the rule.

1. Choose a destination, enter a name and paste the webhook URL.
2. Select one campaign or **All campaigns**.
3. Choose **Reply received** for personal replies, including requests to unsubscribe. Choose **Auto reply received** for automatic replies.
4. Select **Add connection**. For a custom endpoint, save the [signing secret](/docs/integrations).

Outhey queues the event when it saves a reply from a lead. Webhooks use the campaign and event filters on the connection. Rule conditions and the pause switch do not affect delivery. **Run test** in the rule editor sends nothing.

A webhook receives the message, thread, lead, mailbox and campaign IDs and the receipt time. It receives no subject, message text or email address. Use `data.thread_id` to open the conversation at `/app/inbox?thread=<thread_id>`.

## Review drafts from an assistant

Open [Assistant](/app/automations?tab=assistant) to set up automatic drafts. OpenRouter receives reply text and label definitions. Draft requests also include your [default brief](/app/ai).

1. Check the OpenRouter model. If your installation allows workspace keys, use **Set workspace key** to enter a model ID and key.
2. Under **Reply labels**, choose a label, describe when it applies and select **Enable label**.
3. Enter an assistant name. Under **Draft for**, choose one label or all enabled labels. Select **Create assistant**, then **Turn on**.
4. Review each suggested draft. Select **Edit in inbox** to prepare a reply or **Dismiss** to discard the suggestion.

## Check what ran

In **History**, select a rule to filter recent runs. Open **Conversation** to see the message and the result. To stop new runs, return to **Rules** and pause the rule.
