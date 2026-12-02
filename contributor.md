# Contributing

Thank you for your interest in contributing to `@deepstackdevs/shopify-key-auth`!
Contributions from the community are welcome.

## Before you start

- For a significant change, open an issue first to discuss the proposed approach.
- Keep changes focused and consistent with the existing code and documentation.
- Never include credentials, private keys, access tokens, or other secrets in a
  commit or pull request. Use placeholders in examples.

## Development

1. Fork the repository and clone your fork.
2. Use Node.js 18 or newer, then install dependencies:

   ```bash
   npm install
   ```

3. Make your changes and add or update tests when behavior changes.
4. Run the checks before opening a pull request:

   ```bash
   npm run typecheck
   npm run build
   npm test
   ```

## Pull requests and review

1. Push your changes to a branch in your fork and open a pull request against
   this repository's `main` branch.
2. Describe the change, its motivation, and any relevant testing. Link related
   issues and call out anything that needs special review.
3. Be responsive to review feedback and update the pull request as needed.
4. A maintainer will review the code and must explicitly approve the pull request
   before it is merged. Only a maintainer may merge changes into `main`; opening
   a pull request or passing automated checks does not grant merge approval.

Please do not merge your own contribution or push directly to `main`.

## Reporting issues

Use the repository's GitHub Issues page to report bugs or suggest improvements.
Include steps to reproduce, expected and actual behavior, and relevant
environment details. Remove secrets and personal data from logs and examples.
