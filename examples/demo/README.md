# Offline demo

One page that shows what **Mom**, **Dad**, **Lee** and **Harvey** see in myctx. To run a real server with fictional accounts, use the [agent demo](../integrations/rauthy-external-as/README.md).

<a name="read-only-preview"></a>

Open the [live preview](https://ownrun.github.io/myctx/). Or choose a [release](https://github.com/ownrun/myctx/releases) that includes `myctx-demo.html`, and download the file. It works offline without an account.

1. In **Shared policy**, preview the PDF as **Dad** and find the renewal date. Switch to **Lee**. The same filter now returns no results.
2. In **One new reader**, compare **Mom**, **Dad** and **Dad after sharing**. Dad can find the note only after Mom shares it.
3. In **Project history**, compare the current decision Lee can read with the earlier drafts Harvey can also open.
4. In **Sensitive document**, choose **For one day** and **Retry in chat**. End the approval, then compare **Unknown app**.

The chat simulates a read of a fictional document embedded in the download. Open the file with `#approval` to start there.

Each view comes from a [query run under that account](preview/snapshot.sql). The download contains all the fictional snapshots. Switching accounts and filtering run in your browser.

To build the page yourself, you need Docker Compose and Python 3:

```sh
bash examples/demo/preview/render.sh > demo.html
```

It runs the [stories](stories.sql) in a temporary PostgreSQL and removes it afterwards.
