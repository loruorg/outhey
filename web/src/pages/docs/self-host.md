---
layout: ../../layouts/Guide.astro
title: Run Outhey on your own server
description: Install Outhey with Docker Compose, create the first account, and set up backups and social publishing.
---
# Run Outhey on your own server

Install Git, Docker with the Compose plugin, and OpenSSL. Run these commands in a terminal.

```sh
git clone https://github.com/loruorg/outhey.git
cd outhey
./scripts/setup.sh
```

The script creates a private `.env` file on the first run. It builds the web server and mail service, starts PostgreSQL, and waits for the services to start.

1. Open [localhost:4020/setup](http://localhost:4020/setup) on the same machine.
2. Create the first account and workspace. Keep the setup page private until you finish this step.
3. Open Mailboxes. Connect a test mailbox and check the connection before you import contacts.

## Use your own domain

Set `TP_PUBLIC_URL` in `.env` to your public HTTPS address. Forward requests from your HTTPS proxy to `127.0.0.1:4020`. Keep the database and API ports private. Run `docker compose up -d --wait` to apply changes. The [configuration reference](https://github.com/loruorg/outhey/blob/main/docs/self-host/configuration.md) lists the settings.

## Connect social accounts

Open [Social posts](/app/social) and connect your ViceVox account. Your server must be able to reach ViceVox. You can publish now or [schedule a post](/docs/vicevox). Email campaigns work without this connection.

## Back up your installation

Run `docker compose --profile backup up -d backup` to start database backups. Store a separate encrypted copy of the backups, the app data volume, and `.env` off the server. Keep the encryption key. You need it to read saved credentials after a restore.

## Update Outhey

Back up the database and the application files. Run `git pull --ff-only`, then run `./scripts/setup.sh` again. The script keeps your existing settings. To stop the services and keep their data, run `docker compose down`.
