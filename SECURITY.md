# Security

This server stores people's encrypted journals, so we take security reports
seriously.

## Reporting a problem

Please report it privately, not in a public issue: on GitHub, open the
**Security** tab of this repository and choose **Report a vulnerability**.
Include what you found, how to reproduce it, and what someone could do with
it. We'll reply within a week and credit you when the fix ships unless you'd
rather not be named.

## What's in scope

- Anything that lets the server, or someone who has its disk, read a
  journal, or learn more about it than the README's "How encryption works"
  says it can.
- Getting into another account, getting around rate limits, admin rights or
  API key scopes.
- The web page (`web/`) and the Docker image.

Out of scope: weaknesses of a particular deployment (no HTTPS, an open
sign-up on the internet) that the README already warns about.

## Supported versions

Fixes go into the latest release. Please update before reporting.
