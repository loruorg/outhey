---
layout: ../../layouts/Guide.astro
title: Start mailbox warmup
description: Set up a warmup pool, control the daily increase and check mailbox readiness.
---

# Start mailbox warmup

Use two active mailboxes on different domains. They need to belong to the same warmup pool.

## Connect your mailboxes

Open [Mailboxes](/app/mailboxes?connect=1) and choose where the mailbox is.

- **Google**: on outhey.com you connect Gmail with an app password. Turn on 2-Step Verification in the Google account, [create an app password](https://myaccount.google.com/apppasswords) and enter it in place of the account password.
- **Microsoft 365**: sign in at Microsoft. If Microsoft asks for approval, an admin of your organization signs in on that page once and accepts for everyone.
- **IMAP and SMTP**: enter the address and select **Find servers**. Check both server settings and select **Connect and check**.

Repeat for the second mailbox. Correct connection errors before you start warmup.

## Start a private pool

1. Open [Warmup](/app/warmup) and select a mailbox.
2. Under **Ramp**, choose **Default private pool**. Set **First day**, **Daily increase** and **Daily limit**. Select **Save settings**.
3. Select **Start warmup**. This starts real email exchanges with eligible mailboxes in the pool.
4. Select the second mailbox and start warmup in the same pool.

A private pool keeps exchanges within the workspace. A shared pool can include other workspaces on the same server. Other participants can see the sending address in the mail they receive.

## Check progress

A day counts toward the ramp after a successful send. If the volume stays at zero, open **Pairings** to check the other mailboxes and **Readiness** to see what blocks delivery.

Use **Messages** to inspect exchanges. **Placement** shows where the receiving mailbox found the mail. For a separate placement test, select **Test placement**.

Select **Stop warmup** to stop exchanges for one mailbox. If Outhey stopped warmup automatically, correct the reported problem and select **Resume warmup**.
