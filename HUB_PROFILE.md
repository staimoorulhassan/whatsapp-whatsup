# WHATSUP NOW — engagement profile

Managed by CYBER HUB. Values are injected into this process environment and also written to `.env` in this folder.

Repository: https://github.com/staimoorulhassan/whatsapp-whatsup
Entrypoint: `src/cli.py`
Role: WhatsApp call IP exposure

## Profile
- `CAPTURE_TIMEOUT` = `30`
- `GEOLITE_DB_PATH` = `./GeoLite2-Country.mmdb`
- `BACKUP_GEO_SERVICE` = `http://ip-api.com/json/`
- `MAXMIND_ACCOUNT_ID` = *(unset)*
- `MAXMIND_LICENSE_KEY` = *(unset)*

## Authorization
Call metadata is personal data: capture only your own device and numbers you are authorised to test.

Run from the hub, or by hand:

```bash
cd whatsup-now
.venv/bin/python src/cli.py
```