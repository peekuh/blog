+++
title = "how i work with agents"
date = 2026-12-15
type = "posts"
author = "Srijan"
authorTwitter = "lpeekl"
readingTime = true
cover = "/how-i-use-ai-cover.jpg"
aliases = ["/agents/"]
+++

I split my work across 2 vm’s, one laptop and a smartphone.

I use [Tern](https://stencil.so/tern) which is a terminal that makes switching between machines convenient. It also has a native mobile app which lets me work on the go.

The neat part is that Tern uses an [Iroh](https://iroh.computer/) relay, which means my phone doesn’t need to be on my [Tailnet](https://tailscale.com/) for it to connect to any of my machines. A bunch of payments apps don’t like your phone being on a private network so this is a nice to have.

The coding harness i use is called [OMP](https://omp.sh/). i prefer it over codex/claude code because

1. Its opensource
2. Which means its infinitely customizable. Here are some extensions i made for my workflow
   1. <https://github.com/peekuh/pi-voice>
   2. <https://github.com/peekuh/pi-side>
3. It has a couple of nifty commands i like
   1. /tan which kicks off work in a background agent
   2. /fork which lets you branch the conversation into a new session that opens in  a new pane in your multiplexer
   3. /snapcompact which is a lot faster, and arguably, more accurate than conventional compaction

For frontend/design work i’ve been enjoying [agentation](https://www.agentation.com/). It lets you annotate instructions in your browser instead of having to describe changes to your agent by hand.

Here are some [skills](https://github.com/peekuh/skils) that i like to use.
