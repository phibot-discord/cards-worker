# phi-cards

Cloudflare Worker on `cards.phibot.dev`: the only way to the private R2 bucket `phi-web-cache` that holds the webui's rendered score cards. Browsers download cards from it, and the site itself looks cards up, stores, reads and deletes them through it; the site has no R2 credentials for this bucket.
