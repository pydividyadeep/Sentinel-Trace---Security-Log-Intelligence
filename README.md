# Sentinel-Trace: Security Log Intelligence

Analyses authentication logs, detects possible brute-force attacks and saves the results.

- **Front end:** React, TypeScript, Vite
- **Back end:** Java 17+ (built-in HTTP server), JDBC
- **Database:** MySQL

## Run locally

You need Node.js, Java 17+, Maven and MySQL.

1. Create the database (from the project folder, in Command Prompt or a Unix shell):
   `mysql -u root -p < database/schema.sql`
2. Set your database password, then start the back end:
   - Windows Command Prompt: `set DB_PASSWORD=your_password`
   - PowerShell: `$env:DB_PASSWORD="your_password"`
   - macOS/Linux: `export DB_PASSWORD=your_password`

   Then: `cd backend` and `mvn compile exec:java`
3. In a second terminal, from the project folder: `npm install` then `npm run dev`
4. Open the address shown in the terminal.

## API

| Method | Path | Purpose |
|---|---|---|
| POST | /api/analyses | Analyse and save a log |
| GET | /api/analyses | Latest 10 saved analyses |
| GET | /api/analyses/{id} | One analysis |
| PATCH | /api/events/{id} | Mark an event OPEN or RESOLVED |
| DELETE | /api/analyses/{id} | Delete an analysis |
| GET | /api/top-ips | Top attacking IPs (stored procedure) |

## Log format

`YYYY-MM-DD HH:MM:SS,IP_ADDRESS,USERNAME,STATUS` where status is SUCCESS or FAILED.

## Note

There is no login system, so run this on your own computer only.
