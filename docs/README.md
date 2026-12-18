# Documentation map

<!-- contents -->
**Contents** &nbsp; [1. Guides](#1-guides)
<!-- /contents -->

![Agents and browsers sign in through an identity provider and use one myctx server. PostgreSQL handles permissions and search. Files live on disk or in encrypted S3. Imports, PDF text extraction and embeddings are optional.](assets/overview.svg)

<a name="evaluate-and-try"></a>
<a name="1-evaluate-and-try"></a>
<a name="try-it-first"></a>
<a name="1-try-it-first"></a>
<a name="use-myctx"></a>
<a name="2-use-myctx"></a>
<a name="using-myctx"></a>
<a name="use-your-own-data"></a>
<a name="2-use-your-own-data"></a>
<a name="self-host-and-operate"></a>
<a name="3-self-host-and-operate"></a>
<a name="run-a-server"></a>
<a name="3-run-a-server"></a>
<a name="understand-and-contribute"></a>
<a name="4-understand-and-contribute"></a>
<a name="develop-and-evaluate"></a>
<a name="4-develop-and-evaluate"></a>

## 1. Guides

| Goal | Guide |
| --- | --- |
| Try myctx locally | [Quick Docker Compose demo](../README.md#quick-docker-compose-demo), [first note](../examples/integrations/rauthy-external-as/README.md#try-it-in-two-chats) |
| Try a demo | [Read-only preview](../examples/demo/README.md#read-only-preview), [browser demo](../examples/demo/README.md#browser-demo), [MCP agent demo](../examples/integrations/rauthy-external-as/README.md), [all examples](../examples/README.md) |
| Learn records and workflows | [Using myctx](using.md) |
| Control who sees what | [Sharing and access](sharing.md) |
| Connect an AI assistant | [Agent setup](agent-setup.md) |
| Import from a cloud drive | [Move one document](using.md#move-one-document-from-a-drive) |
| Deploy a server | [Production setup](setup.md), [identity provider and OAuth requirements](setup.md#register-the-oidc-client) |
| Operate and upgrade | [Operations hub](operations.md), [search](operations/search.md), [storage](operations/storage.md), [usage quotas](operations/quotas.md), [backup and restore](operations/backup-and-restore.md) |
| Understand the design | [Architecture](architecture.md), [decisions](decisions/), [search quality](research/search-quality.md) |
| Contribute or report a vulnerability | [Contributing](../CONTRIBUTING.md), [Security policy](../SECURITY.md) |
