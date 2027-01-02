# Older changes
## 1.0.0 (2026-07-07)
- (copilot) Adapter requires node.js >= 22 now

## 0.1.10 (2026-04-29)

- Harden error handling: certificate loading, renewal, cleanup and adapter teardown are now individually guarded so a single failure no longer aborts the entire operation
- Fix: register server `error`/`close` handlers before calling `listen()` (correct Node.js pattern)
- Code quality: remove inconsistent `typeof this.terminate` guards, rename misleading `certHashes` to `certPemCache`, fix template literal formatting

## 0.1.9 (2026-04-06)

- Optimize logging behavior: request logs now use debug level, transient backend restart errors are logged as debug with details, and startup logs are less noisy
...
- Harden certificate handling: hosts with configured but unavailable certificates now fail closed for HTTPS/WSS instead of falling back silently
- Improve `info.connection` state handling: state is now true only when both HTTP and HTTPS listeners are active

## 0.1.8 (2026-03-26)
- Update GitHub Actions test matrix (Node.js 20, 22, 24)
- Address reviewer suggestions (use `node:` prefix, specific state roles, interval limiting)
- Fix linting errors

## 0.1.7 (2026-03-20)

- Docs: remove generic installation section per S6014

## 0.1.6 (2026-03-16)

- Add rich README header with badges and logo
- Update release workflow documentation
- Switch to NPM Trusted Publishing

## 0.1.5 (2026-03-13)

- Fix GitHub repository checker issues (E8903, E8912)
- Migrate dependabot automerge workflow to new iobroker-bot-orga action
- Add github-actions ecosystem to dependabot config
- Add CI workflow dependency: adapter-tests now requires check-and-lint
- Add auto-merge configuration

## 0.1.4

- Add CI/CD workflows (test-and-release) and adapter tests
- Add dependabot auto-merge workflow
- Fix: use `this.setInterval`/`this.clearInterval` per ioBroker best practices
- Fix: remove redundant mocha devDependency (included in @iobroker/testing)
- Clean up README installation section

## 0.1.3

- Add ESLint with @iobroker/eslint-config, auto-fix all issues
- Add @alcalzone/release-script with all plugins
- Add .vscode/settings.json with JSON schema definitions

## 0.1.2

- Update dependencies to satisfy adapter checker requirements
- Add responsive layout (xs/lg/xl) to jsonConfig
- Add Changelog and License sections to README

## 0.1.1

- Fix crash on unknown HTTPS host (421 response instead of UNCAUGHT_EXCEPTION)
- Add i18n for all 11 ioBroker languages
- Update dependencies (@iobroker/adapter-core, @iobroker/testing)

## 0.1.0

- Initial release
