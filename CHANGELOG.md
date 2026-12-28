# Changelog

## [0.23.24](https://github.com/pontivehq/pontive-go/compare/v0.23.23...v0.23.24) (2026-12-28)


### Bug Fixes

* **management:** regenerate from management-api v1.180.36, a plan change's preview ([2571044](https://github.com/pontivehq/pontive-go/commit/2571044497e3d1355e2a1dc54d6a61d61a370857))
* **management:** regenerate from management-api, a product priced as a share of an amount ([257b580](https://github.com/pontivehq/pontive-go/commit/257b5801ee00b0861c5cd7750356269fc747f617))

## [0.23.23](https://github.com/pontivehq/pontive-go/compare/v0.23.22...v0.23.23) (2026-12-19)


### Features

* **serverauth:** embedded sign-in in server mode, as @pontive/server does it ([0517be2](https://github.com/pontivehq/pontive-go/commit/0517be2b7b43a64f4354be19c6fdd6d6bbc7538c))

## [0.23.22](https://github.com/pontivehq/pontive-go/compare/v0.23.21...v0.23.22) (2026-12-19)


### Bug Fixes

* **management:** regenerate from management-api v1.180.25, a connection's clients, a grant's connections and the connection approval action ([3424a00](https://github.com/pontivehq/pontive-go/commit/3424a00ce0cf94eec3f67b6be88ada8e0bcda5cf))

## [0.23.21](https://github.com/pontivehq/pontive-go/compare/v0.23.20...v0.23.21) (2026-12-19)


### Features

* **mcpsdk:** ToolScopes elicits the link a tool's provider token needs the user to open ([56c0db3](https://github.com/pontivehq/pontive-go/commit/56c0db31646c411b833945046117a1822a6ead50))
* **providertoken:** a user's provider token for an agent or an API's backend, and the connection approval action ([5b06c81](https://github.com/pontivehq/pontive-go/commit/5b06c81a9c6f8083a18dd38ede3ed04227a695e7))

## [0.23.20](https://github.com/pontivehq/pontive-go/compare/v0.23.19...v0.23.20) (2026-12-19)


### Bug Fixes

* **management:** regenerate from management-api 585a479, an app's connections and a user's connected accounts ([fc9b1a9](https://github.com/pontivehq/pontive-go/commit/fc9b1a910b06edd0db671675dd30298998e01e46))
* **management:** regenerate from management-api b36f5f5, the default app is a setting and actor totals are a search ([9a0f806](https://github.com/pontivehq/pontive-go/commit/9a0f8067e7678f926c7e9cbc5bd974efa00c0c8a))
* **serverauth:** the login route forwards invite_token to /authorize ([90c5844](https://github.com/pontivehq/pontive-go/commit/90c58444efc6885d5f935b0638b10614b4b422a0))

## [0.23.19](https://github.com/pontivehq/pontive-go/compare/v0.23.18...v0.23.19) (2026-12-19)


### Features

* **resourcefilter:** GORM scopes, ? placeholders on Postgres, TextArray and the select's and where's own parameters ([b020289](https://github.com/pontivehq/pontive-go/commit/b020289bc8571c0e2f4b134231a988ce3a32f5dc))


### Bug Fixes

* regenerate from management-api bf64181 and platform-management-api dab8e22 ([a9bc46e](https://github.com/pontivehq/pontive-go/commit/a9bc46e9fe84779905da78df602549bb9ad8da6d))
* **resourcefilter:** Get refuses a field it does not know, read from the body as it came ([caf4121](https://github.com/pontivehq/pontive-go/commit/caf4121e92ad07bc2accec0b758a30232917c625))

## [0.23.18](https://github.com/pontivehq/pontive-go/compare/v0.23.17...v0.23.18) (2026-12-19)


### Features

* **resourcefilter:** a resource filter as SQL for Postgres, MySQL and SQLite ([91fead9](https://github.com/pontivehq/pontive-go/commit/91fead9ea4a93a6472f5439c07aac485ea852217))

## [0.23.17](https://github.com/pontivehq/pontive-go/compare/v0.23.16...v0.23.17) (2026-12-19)


### Bug Fixes

* **management:** regenerate from management-api ef116f5 and platform-management-api v1.69.9, a third-party client is a connected app ([e2a0d3b](https://github.com/pontivehq/pontive-go/commit/e2a0d3bc004c5d5a44cb3fecf72699bb468b4eae))
* **serverauth:** a failed hosted sign-in lands on the SDK's error page, not a /login the app doesn't have ([d4a179a](https://github.com/pontivehq/pontive-go/commit/d4a179a44428d6f63010d545ccdd7de0a86c5473))

## [0.23.16](https://github.com/pontivehq/pontive-go/compare/v0.23.15...v0.23.16) (2026-12-19)


### Bug Fixes

* **serverauth:** sign in with the scopes a new app allows, without offline_access ([eb6a80b](https://github.com/pontivehq/pontive-go/commit/eb6a80ba2639f5e0ceaf9c4d1f5342827914bbdf))

## [0.23.15](https://github.com/pontivehq/pontive-go/compare/v0.23.14...v0.23.15) (2026-12-19)


### Bug Fixes

* **transactions:** shared vectors cover invalid_request answers ([2c7f7af](https://github.com/pontivehq/pontive-go/commit/2c7f7af36597f7a2b5103c3c3a6a1f4f47ecd02d))

## [0.23.14](https://github.com/pontivehq/pontive-go/compare/v0.23.13...v0.23.14) (2026-12-19)


### Bug Fixes

* **transactions:** ToolTransactionID keeps its name ([6043b31](https://github.com/pontivehq/pontive-go/commit/6043b317eebbd2ad4a53262aaa50fae21b9ad0e0))

## [0.23.13](https://github.com/pontivehq/pontive-go/compare/v0.23.12...v0.23.13) (2026-12-19)


### Features

* the transactions package, POST /v1/transactions/authorize (pontive-spec 56 D2, amended 2026-12-19) ([1666323](https://github.com/pontivehq/pontive-go/commit/16663232f099a437c548f3d9b2b7f398bd2febdb))


### Bug Fixes

* **mcpsdk:** ToolDecision and ToolDecisions keep their names, as in pontkit and pontive-python ([db0da31](https://github.com/pontivehq/pontive-go/commit/db0da310a788b8296352e6115fddd34463719bb1))

## [0.23.12](https://github.com/pontivehq/pontive-go/compare/v0.23.11...v0.23.12) (2026-12-18)


### Bug Fixes

* **serverauth:** sign in for an API of the app's own, so the session's access token calls it ([ffba541](https://github.com/pontivehq/pontive-go/commit/ffba541ae0f32af9adc7251fb3e91ab332fcaf44))

## [0.23.11](https://github.com/pontivehq/pontive-go/compare/v0.23.10...v0.23.11) (2026-12-18)


### Bug Fixes

* **serverauth:** sign-out lands on the home page; one signed-out 401 ([bb32330](https://github.com/pontivehq/pontive-go/commit/bb32330bf8a78d517d311e9da4be02930db4078a))

## [0.23.10](https://github.com/pontivehq/pontive-go/compare/v0.23.9...v0.23.10) (2026-12-18)


### Bug Fixes

* **platform:** regenerate from platform-management-api 96d5a47, a workspace has no slug ([f8043ba](https://github.com/pontivehq/pontive-go/commit/f8043badfea5f698f56cb85b5c66df8bac9e3d15))

## [0.23.9](https://github.com/pontivehq/pontive-go/compare/v0.23.8...v0.23.9) (2026-12-18)


### Bug Fixes

* **decisions:** a call its caller can fix says what to change ([a03a141](https://github.com/pontivehq/pontive-go/commit/a03a1419eaf0d124d0c0cfecd323f6303d85d53a))
* gateway and middleware answers never carry an error's own text ([6487d61](https://github.com/pontivehq/pontive-go/commit/6487d617e48ed6374c13d30cd5361b378d660ada))

## [0.23.8](https://github.com/pontivehq/pontive-go/compare/v0.23.7...v0.23.8) (2026-12-17)


### Bug Fixes

* **platform:** regenerate from management-api v1.180.8 and platform-management-api v1.69.1, the instance's powered_by_badge ([fa88d69](https://github.com/pontivehq/pontive-go/commit/fa88d69e42e5ad7ae8e807bcc5811d1844b71f24))

## [0.23.7](https://github.com/pontivehq/pontive-go/compare/v0.23.6...v0.23.7) (2026-12-17)


### Bug Fixes

* **decisions:** a paid MCP tool's session fallback transaction id hashes the session id ([2614e53](https://github.com/pontivehq/pontive-go/commit/2614e53e449e87019d9486cb2be235857f49a0a2))

## [0.23.6](https://github.com/pontivehq/pontive-go/compare/v0.23.5...v0.23.6) (2026-12-17)


### Features

* **authz:** Evaluate answers why a check was denied, and a check the host did not answer as UnavailableError ([d14393c](https://github.com/pontivehq/pontive-go/commit/d14393c8da4aefe050d6fbbc0078f8be2c16d83c))
* **decisions:** GatewayErrorResponse answers a caller's invalid call 400 and no answer from Pontive 503 ([f9c6e50](https://github.com/pontivehq/pontive-go/commit/f9c6e501c2bc4745bd8e479e30dfb0d534ec2f3d))
* **decisions:** PendingLateWrites counts the late writes the client holds in memory ([6e251fd](https://github.com/pontivehq/pontive-go/commit/6e251fdc21b9b6c743b93871ebfcf28b46c7f3f9))
* **decisions:** RouteCallFor names a route's call from its method, template, path parameters and query ([5913c68](https://github.com/pontivehq/pontive-go/commit/5913c68c882ac62fd56ede39bc0dfbe3aa4b96ec))

## [0.23.5](https://github.com/pontivehq/pontive-go/compare/v0.23.4...v0.23.5) (2026-12-17)


### Bug Fixes

* CheckMCPHeaders compares Mcp-Name whenever it is sent, with or without Mcp-Method ([c714975](https://github.com/pontivehq/pontive-go/commit/c7149755289a78135f5d7b10347a9183c6b65080))
* **decisions:** every decision sends its call_digest and audience, and answers the replay refusals ([457e336](https://github.com/pontivehq/pontive-go/commit/457e3366b2b9e178e2491a001597f611e3d81d08))
* **management:** regenerate from management-api 1.180.6, where a decision requires its call_digest ([0c0ab30](https://github.com/pontivehq/pontive-go/commit/0c0ab30d5b602bc6c865e779e087464631a8913a))
* **management:** regenerate from management-api 763125bd, and the two replay codes ([c622b95](https://github.com/pontivehq/pontive-go/commit/c622b9554d2f5e74a4978ebcecf137ef00956a87))
* **resourceserver:** a check by token names the API the token was verified for ([b624b90](https://github.com/pontivehq/pontive-go/commit/b624b9096127966a97ad438e6f3a2ac1940299b4))

## [0.23.4](https://github.com/pontivehq/pontive-go/compare/v0.23.3...v0.23.4) (2026-12-17)


### Features

* answers as data and the MCP body read from bytes; RequireToolScopes refuses a body read two ways ([13df6c3](https://github.com/pontivehq/pontive-go/commit/13df6c3794dd58a528e281069e571484d6959b81))

## [0.23.3](https://github.com/pontivehq/pontive-go/compare/v0.23.2...v0.23.3) (2026-12-17)


### Bug Fixes

* a catalog template reference's Key is a plain string, from management-api v1.180.4 ([0178537](https://github.com/pontivehq/pontive-go/commit/0178537fc19e66b09f092d1834f4a45ba48c5cdd))

## [0.23.2](https://github.com/pontivehq/pontive-go/compare/v0.23.1...v0.23.2) (2026-12-17)


### Bug Fixes

* **management:** TemplateImportRequest imports a catalog template by reference, and ErrEffectiveAtBeforeRates ([c557210](https://github.com/pontivehq/pontive-go/commit/c5572104f71073b658069bc6b83d4eab3c5de932))
* the management client from management-api v1.180.3, a catalog template imported by reference ([078f9f4](https://github.com/pontivehq/pontive-go/commit/078f9f43a23a74962e5ed757844ae9fe75f3c64a))

## [0.23.1](https://github.com/pontivehq/pontive-go/compare/v0.23.0...v0.23.1) (2026-12-17)


### Bug Fixes

* the management client from management-api v1.180.1, whose sign-up fields are login_ids ([309e40c](https://github.com/pontivehq/pontive-go/commit/309e40cef1414ec1afb242139acbdf7ac86377ed))

## [0.23.0](https://github.com/pontivehq/pontive-go/compare/v0.22.1...v0.23.0) (2026-12-16)


### Features

* **decisions:** the late write after a billing outage is billing's record-only consume ([ebc9dc0](https://github.com/pontivehq/pontive-go/commit/ebc9dc0e9270c27afdce59f9945589b29b9a18b0))
* **management:** catalog templates, rendered and imported create_only ([33dfcfd](https://github.com/pontivehq/pontive-go/commit/33dfcfd6cd473d6b84848f8031573ce43aee9c74))
* **management:** the agents quantity mode, installed-agent limits and installed_agent_limit_reached ([1e71d61](https://github.com/pontivehq/pontive-go/commit/1e71d6108605c484903463c627de0f5c629bdb5b))
* the agents mode, installed-agent limits and catalog templates, regenerated from pontive-sdk-gen 8c33e63 ([03feae6](https://github.com/pontivehq/pontive-go/commit/03feae6269dc0f9896863978f6892ef2c39b1641))


### Bug Fixes

* **decisions:** a late write releases the hold a lost answer left, once every line is recorded ([a9e24c9](https://github.com/pontivehq/pontive-go/commit/a9e24c9ba4eb0d14fba9253e8d3ab5307d9dda72))

## [0.22.1](https://github.com/pontivehq/pontive-go/compare/v0.22.0...v0.22.1) (2026-12-16)


### Bug Fixes

* **ai:** ai.KeyPrefix names the preset's features and llm_call as billing renders them ([119ab10](https://github.com/pontivehq/pontive-go/commit/119ab10498b5d34f1deb1e94901a6f223395815b))
* **ai:** one line of each call carries call, and a key prefix is checked as billing checks it ([75300d6](https://github.com/pontivehq/pontive-go/commit/75300d67bb42d3247e23d8af3a90f04e1613fad2))
* **ai:** the call marker lands on the settle line billing gives the hold's first line ([4d8cc99](https://github.com/pontivehq/pontive-go/commit/4d8cc994051c85d9d7b5c3032f600903bd1db945))

## [0.22.0](https://github.com/pontivehq/pontive-go/compare/v0.21.0...v0.22.0) (2026-12-16)


### Features

* **ai:** billing/ai meters OpenAI and Anthropic calls for the verified caller ([322cf0c](https://github.com/pontivehq/pontive-go/commit/322cf0c414271259c8ce9f872fe72ef78346a8ea))
* **billing:** a hold from a token, settled and released in the background ([5c2ddf1](https://github.com/pontivehq/pontive-go/commit/5c2ddf16db1e2f27919505e4d522676c641590c4))


### Bug Fixes

* **ai:** align the metered transport with pontkit's WP19 ([b6ed6aa](https://github.com/pontivehq/pontive-go/commit/b6ed6aa9a2bc5aa27ceaf0e4e21cc858e2d54da0))

## [0.21.0](https://github.com/pontivehq/pontive-go/compare/v0.20.0...v0.21.0) (2026-12-16)


### Features

* **authz:** a check's scopes are tested before anything is asked ([6f24ec8](https://github.com/pontivehq/pontive-go/commit/6f24ec86fc25e906d061ec9a232bc1b67fee00ec))
* **billing:** a check or consume from a token names the organization as the subject ([45a5a46](https://github.com/pontivehq/pontive-go/commit/45a5a4680f546efd1529f427e49781a181b155e9))
* **decisions:** decide a paid call in one request, with holds settled off the response path ([ebe69f2](https://github.com/pontivehq/pontive-go/commit/ebe69f23e43ddc2c6e405f53e378a244c944d94f))
* **decisions:** the package answers pontkit's shared decision vectors ([21bc9e5](https://github.com/pontivehq/pontive-go/commit/21bc9e509d4a53c8a22695eabe7112961ed79e08))
* **management:** a decision's entitlement half is read by its object ([1756268](https://github.com/pontivehq/pontive-go/commit/17562687833ff5435b469ab9f8587d72a18c8afd))
* **mcpsdk:** paid tools are decided from a per-tool map ([0700cb3](https://github.com/pontivehq/pontive-go/commit/0700cb3f30e4e6790b3fd29267f34c8cb773f918))


### Bug Fixes

* **decisions:** WriteError answers customer_unresolved 422, as the API does ([c845486](https://github.com/pontivehq/pontive-go/commit/c845486e93025826ab8e82ee63db23d9c1da56d5))
* **mcpsdk:** a paid tool's approval is asked for by URL-mode elicitation ([d2ddbee](https://github.com/pontivehq/pontive-go/commit/d2ddbeea68e896cfb816e5c01d8d55544ef5454e))

## [0.20.0](https://github.com/pontivehq/pontive-go/compare/v0.19.0...v0.20.0) (2026-12-16)


### Features

* an API's backend service account, and an app update merges each config section, regenerated from pontive-sdk-gen 140c438 ([2854c1f](https://github.com/pontivehq/pontive-go/commit/2854c1fdb4b363b6891d6bf4fba06eb8cd69ba9f))
* decisions, billing holds and access explanation, regenerated from pontive-sdk-gen cfcbbf4 ([38d79bf](https://github.com/pontivehq/pontive-go/commit/38d79bfcf6fc529ce82f9554116364dd3121fb7d))

## [0.19.0](https://github.com/pontivehq/pontive-go/compare/v0.18.0...v0.19.0) (2026-12-15)


### Features

* a request can send null to clear a field, and an answer's null is nil, regenerated from pontive-sdk-gen 95734e7 ([959a0bb](https://github.com/pontivehq/pontive-go/commit/959a0bbec59a6ce854a079d8d55610912806c1b1))


### Bug Fixes

* an optional request field is a pointer, and a Nullable only where null clears it, regenerated from pontive-sdk-gen f82447b ([1e6da46](https://github.com/pontivehq/pontive-go/commit/1e6da4613d36649f05a8e7a66b6b3a60008c6d41))

## [0.18.0](https://github.com/pontivehq/pontive-go/compare/v0.17.0...v0.18.0) (2026-12-15)


### Features

* actor limits' refusals match their own sentinels, and a check or consume answers the actor limit that refused ([d78f234](https://github.com/pontivehq/pontive-go/commit/d78f234786351af6977d72f7a1c93ac826b82bf7))

## [0.17.0](https://github.com/pontivehq/pontive-go/compare/v0.16.0...v0.17.0) (2026-12-15)


### Features

* actor limits and the Last used badge setting, regenerated from management-api 451cd2b ([2c764e9](https://github.com/pontivehq/pontive-go/commit/2c764e91b3da060e18afc35214722998f5e1de8e))

## [0.16.0](https://github.com/pontivehq/pontive-go/compare/v0.15.0...v0.16.0) (2026-12-15)


### Features

* **platform:** preview and upgrade a project to b2b, with typed refusals ([bfbd4ea](https://github.com/pontivehq/pontive-go/commit/bfbd4eaeba807e00e9343cc056877f209de16d91))

## [0.15.0](https://github.com/pontivehq/pontive-go/compare/v0.14.0...v0.15.0) (2026-12-15)


### Features

* no user billing subject, regenerated from management-api 313f29e ([8f14a59](https://github.com/pontivehq/pontive-go/commit/8f14a59e3c8760c3fd02182fca9987a8bdb01d68))

## [0.14.0](https://github.com/pontivehq/pontive-go/compare/v0.13.0...v0.14.0) (2026-12-14)


### Features

* the principal names the third-party client its token was issued to ([36490c7](https://github.com/pontivehq/pontive-go/commit/36490c7e90861808375cce38d0b2a088270db8ff))
* usage and entitlements from a verified token, in the billing package ([767ba94](https://github.com/pontivehq/pontive-go/commit/767ba9408f726fe77e8866ac86467c14d998606b))

## [0.13.0](https://github.com/pontivehq/pontive-go/compare/v0.12.1...v0.13.0) (2026-12-14)


### Features

* usage attribution on ingest, check and consume, and the paying Customer lookup, regenerated from management-api b7fe2e2 ([c63ab2d](https://github.com/pontivehq/pontive-go/commit/c63ab2d81501850a30f7e250dc678ff59ecde2ff))

## [0.12.1](https://github.com/pontivehq/pontive-go/compare/v0.12.0...v0.12.1) (2026-12-10)


### Bug Fixes

* a gated MCP tool's own input rounds on 2026-07-28 spend its approval once ([78d92a6](https://github.com/pontivehq/pontive-go/commit/78d92a6c740e60b4d4afcf4b99b0ce39e0c60c1d))

## [0.12.0](https://github.com/pontivehq/pontive-go/compare/v0.11.0...v0.12.0) (2026-12-10)


### Features

* gated MCP tools send the approval page by URL-mode elicitation ([0d6e97d](https://github.com/pontivehq/pontive-go/commit/0d6e97da8a38e45a5856c19420c352623c4a9fe2))

## [0.11.0](https://github.com/pontivehq/pontive-go/compare/v0.10.1...v0.11.0) (2026-12-10)


### Features

* approval rules take callers, agent_ids and acting, regenerated from management-api aba2388 ([303509f](https://github.com/pontivehq/pontive-go/commit/303509fa668b866c099faf2ae8cc9ee9b724e8b0))

## [0.10.1](https://github.com/pontivehq/pontive-go/compare/v0.10.0...v0.10.1) (2026-12-10)


### Bug Fixes

* approval gates fail closed as approval_unavailable whenever the authz host does not answer ([3da9a35](https://github.com/pontivehq/pontive-go/commit/3da9a35eda573b58e50b12415cf810a7d4ae5f5b))

## [0.10.0](https://github.com/pontivehq/pontive-go/compare/v0.9.0...v0.10.0) (2026-12-09)


### Features

* management clients for approval rules and requests, make-default, and billing alerts, coupons and package migrations ([671720e](https://github.com/pontivehq/pontive-go/commit/671720ee6c5ae719d8bf23ba4a8036a2fb2b421e))

## [0.9.0](https://github.com/pontivehq/pontive-go/compare/v0.8.0...v0.9.0) (2026-12-09)


### Features

* agent approvals, with approval-gated tools and permissions, ApprovalRequiredError and a CIBA helper ([66401b9](https://github.com/pontivehq/pontive-go/commit/66401b94d671e058fc4f643ff3b2cd64d46b48c3))

## [0.8.0](https://github.com/pontivehq/pontive-go/compare/v0.7.0...v0.8.0) (2026-12-05)


### Features

* a token's subject is user_, sa_ or agt_, and ids take the pontive-spec 50 prefixes ([ed87de9](https://github.com/pontivehq/pontive-go/commit/ed87de93e869539de5b9e00f9d0b4879d8f62d31))

## [0.7.0](https://github.com/pontivehq/pontive-go/compare/v0.6.0...v0.7.0) (2026-12-04)


### Features

* **platform:** regenerated for the sandbox environment and the workspace audit log ([31d91a1](https://github.com/pontivehq/pontive-go/commit/31d91a1d5d2dfaeb76fafce9dcf4b2f5e0e3070a))


### Bug Fixes

* **management:** an invoice's test flag reads true in a sandbox instance ([de27270](https://github.com/pontivehq/pontive-go/commit/de272709c394eb97b4fb2fd7314c72f8c7fba0ae))
* **management:** read the region from the sandbox and production secret key shapes ([bd9c6b9](https://github.com/pontivehq/pontive-go/commit/bd9c6b93dd663ec2992b3877685ff48eaf7a3674))

## [0.6.0](https://github.com/pontivehq/pontive-go/compare/v0.5.0...v0.6.0) (2026-12-04)


### Features

* **management:** the login ID policy is Authn.LoginIDPolicy ([a41407b](https://github.com/pontivehq/pontive-go/commit/a41407bf72e627f38b1a6e942d52b7f415f4399b))


### Bug Fixes

* **management:** billing event names carry no billing. prefix in the generated docs ([1ff346f](https://github.com/pontivehq/pontive-go/commit/1ff346f69b92a762d97ccde8859282c4b993f920))

## [0.5.0](https://github.com/pontivehq/pontive-go/compare/v0.4.0...v0.5.0) (2026-12-04)


### Features

* **management:** the Customer's access replaces the subject state ([7ceaad8](https://github.com/pontivehq/pontive-go/commit/7ceaad89114aba8681515603fe965ff777a25b77))
* the platform API client, package platform ([ce95819](https://github.com/pontivehq/pontive-go/commit/ce95819d072623f63384bb7ebfbd9fda9c35c556))

## [0.4.0](https://github.com/pontivehq/pontive-go/compare/v0.3.0...v0.4.0) (2026-12-04)


### Features

* billing currencies and the end customer's customers are paged lists ([08a57f4](https://github.com/pontivehq/pontive-go/commit/08a57f47612971aa90cfe79671a1864d699e7e2e))


### Bug Fixes

* a burst of requests after a key rotation never refuses a token the new key signed ([77ca1a4](https://github.com/pontivehq/pontive-go/commit/77ca1a4d02bc1ed61c469511af756dd477a583ad))

## [0.3.0](https://github.com/pontivehq/pontive-go/compare/v0.2.0...v0.3.0) (2026-12-04)


### Features

* **management:** billing's operations take and return typed structs ([edeb119](https://github.com/pontivehq/pontive-go/commit/edeb11924de6a6dcb4ba90b2d0a7621fb5e0576c))

## [0.2.0](https://github.com/pontivehq/pontive-go/compare/v0.1.0...v0.2.0) (2026-12-03)


### Features

* **management:** the management API client, generated from the API's OpenAPI documents ([1a1558d](https://github.com/pontivehq/pontive-go/commit/1a1558d948c8bb1391574648d53965ecafe4e9ae))


### Bug Fixes

* **management:** the signed-in user's routes are called on the instance's auth domain ([30f10c8](https://github.com/pontivehq/pontive-go/commit/30f10c89758b7d8746ba3dcaf44fbea8c1767167))

## 0.1.0 (2026-12-03)


### Features

* resource server, server sessions and authorization client, mirroring pontkit-server ([05552f2](https://github.com/pontivehq/pontive-go/commit/05552f24c7d80633f3142e95a3b80490b31273c3))


### Bug Fixes

* **resourceserver:** concurrent requests share one key fetch, and a request in the refetch cooldown reads the keys a fetch just brought ([278c76b](https://github.com/pontivehq/pontive-go/commit/278c76b537963e37e54a04ab7d135bf7abb2400f))
