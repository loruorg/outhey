# Record a local walkthrough

Complete setup on a local Outhey instance. Use a separate instance with billing off and no mail or social accounts connected. Its public URL must use a loopback address.

Run this command from the project root with Node.js 22 or later.

```sh
node scripts/seed-demo.mjs http://127.0.0.1:4020
```

Enter your local email address and password. Press Enter at the code prompt if you do not use an authenticator. The terminal hides all three entries. Automation can pass one JSON object with `email`, `password` and optional `code` on standard input. Keep credentials out of command arguments.

Sign in to Outhey and open **Northline Studio**. Leads has 16 fictional contacts. The pipeline has 10 deals. The draft campaign has two email steps and six contacts. The script does not connect a sender, send email or publish posts.

If the script stops, run it again with the same account. It reuses the workspace and adds missing records.
