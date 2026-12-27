# Security

## What a listing means

Similaire lists software made by other people. An entry is published only after it passes the rules in `policy/`, and it is compared with the threat lists again every day. That catches known threats. It can't prove that an app is safe, so check anything before you install it.

The engine only reads what public indexes, APIs and launch sites say about an app. It never downloads, runs or visits a listed app.

## Report a dangerous or wrong listing

Open a [listing report](https://github.com/Rellebruhh/Similaire/issues/new?template=report-listing.yml) with the entry ID or name. Please don't paste the app's link.

Maintainers add the entry's key to `policy/deny.txt`. It is gone from the next catalog, and a new catalog can be built right away.

## Report a security problem in Similaire itself

Please don't open a public issue. Use **Report a vulnerability** in this repository's **Security** tab.
