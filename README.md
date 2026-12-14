# maloney

Audits a team's Bitbucket Data Center repositories for security vulnerabilities on a daily schedule and reports
the critical findings as a pull request, one comment per finding. A false positive is muted by replying to its
comment; the mute holds for later scans.

Status: early. The service boots, loads its configuration and migrates its database; scanning is not there yet.

## Run

```sh
cp teams.example.yaml teams.yaml
mkdir -p data && sudo chown -R 65532:65532 data
docker compose up -d
```

Configuration: `BACKEND_*` environment variables (`backend/internal/config/config.go`) and `teams.yaml`, one
block per team, secrets referenced by environment variable name (`teams.example.yaml`).

## License

MIT
