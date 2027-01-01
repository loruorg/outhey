# Outhey

[Outhey](https://outhey.com) helps sales teams run cold email campaigns, warm up mailboxes and follow up on replies. Use it on [outhey.com](https://outhey.com/pricing) or run it on your own server with Docker Compose.

## Run Outhey locally

Install Git, Docker with Compose, and OpenSSL. In a shell, run

```sh
git clone https://github.com/loruorg/outhey.git
cd outhey
./scripts/setup.sh
```

Open [the setup page](http://localhost:4020/setup) and create the first administrator account. If the form asks for a setup token, use the token in `/var/lib/outhey/bootstrap-token.txt` in the `app` container.

The script creates a private `.env` file on the first run. Keep it with your database and file backups. You need the same encryption key to read stored mailbox credentials after a restore.

For a public installation, set the public URL and configure an HTTPS reverse proxy. See the [self-hosting guide](docs/self-host/configuration.md).

## Run a campaign

1. Open **Mailboxes** and connect a sending account. Check its sending limits and turn on warmup when you are ready.
2. In **Leads**, add a contact or import a CSV file. Review the skipped rows before you confirm the import.
3. In **Campaigns**, choose the audience and mailboxes. Write your steps, check the schedule and review the send preview.
4. Use **Inbox** to assign replies, add notes or schedule a response. Track deals in **Pipeline** and set follow-up dates in **Calendar**.

## Schedule social posts

A workspace owner or admin can connect [ViceVox](https://vicevox.com) from **Social posts**. On a self-hosted server, you can use a ViceVox API key with `content_read` and `content_publish` access to one workspace. Select the accounts your team can use.

Publish now or choose a time. ViceVox runs the schedule. Disconnecting Outhey does not cancel posts already scheduled in ViceVox.

## API and development

The web app and API use the same origin. The [OpenAPI document](http://localhost:4020/api/v1/openapi.json) on your local instance describes the available operations.

See [Contributing](CONTRIBUTING.md) for development tools and tests. Report bugs in [GitHub Issues](https://github.com/loruorg/outhey/issues). Send private security reports to [support@outhey.com](mailto:support@outhey.com).

## Star History

<a href="https://gitdebt.com/loruorg/outhey?ref=readme">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.gitdebt.com/api/repos/loruorg/outhey/chart.svg?theme=dark&animate=1" />
    <img alt="Cumulative GitHub stars for loruorg/outhey over time" src="https://api.gitdebt.com/api/repos/loruorg/outhey/chart.svg?theme=light&animate=1" />
  </picture>
</a>

## Contributors

<a href="https://gitdebt.com/loruorg/outhey?ref=readme">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.gitdebt.com/api/repos/loruorg/outhey/stats/contributors.svg?theme=dark&animate=1" />
    <img alt="Everyone who has landed commits in loruorg/outhey, ranked by commit count" src="https://api.gitdebt.com/api/repos/loruorg/outhey/stats/contributors.svg?theme=light&animate=1" />
  </picture>
</a>

## License

[GNU Affero General Public License, version 3 or later](LICENSE)
