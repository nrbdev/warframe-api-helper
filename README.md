Inspired by [Warframe API Helper](https://github.com/Sainan/warframe-api-helper).

Run `warframe-data-downloader.exe` when Warframe is running to get your authentication data and save your Warframe inventory and ship.

# How it works
The application scans the opened Warframe process' memory to find the authentication data stored. It parses it and uses it to make an authenticated request to the Warframe api to download your inventory.

# Building
- Download [Sun](https://github.com/calamity-inc/Sun)
- Run `sun`