+++
title = "hermes setup"
date = 2026-12-17
type = "posts"
author = "Srijan"
authorTwitter = "lpeekl"
readingTime = true
cover = "/hermes-setup-cover.jpg"
+++

[Hermes](https://hermesagent.com/) is an ephemeral personal agent. I have it running on a VPS so it can run around the clock.

Hermes is connected to [camoufox](https://github.com/daijro/camoucat) which is a fork of firefox that patches the browser at the engine level. This is a lot more consistent than javascript based patching that often leaves traces.

Camoufox, however, only helps making the browser and device look legitimate. It cannot change the IP browsing traffic leaves from.

This is where Tailscale exit nodes come in. I have an old android that all of my browsing traffic is routed to. Since my phone is on a residential IP address, traffic from my VPS looks like it's coming from a legitimate user device.

This setup bypasses almost any bot detection tool, since

1. The browser’s fingerprint is identical to a real browser, not a headless one
2. The traffic comes from a residential IP

Beyond this the possibilities are infinite! You can have hermes do pretty much anything that would involve you using a browser.

Some tasks need mobile devices, [hermes-relay](https://hermes-relay.dev/) lets you sideload hermes on a phone. Although i dont particularly like the idea of having a phone plugged in and reachable at all times.
