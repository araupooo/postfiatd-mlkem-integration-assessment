# Fresh-clone reproduction transcript

Method: pack copied to a clean directory (`/tmp/fresh-pack`, no
`.git`, no caches); commands run there. Inventory reads a postfiatd
checkout at pinned `0085a1ff885d6a446369cf73a4430f75af22be55`; CI
performs the same steps from a fresh fetch of
`https://github.com/postfiatorg/postfiatd.git` and a fresh pinned
liboqs 0.16.0 build.

```sh
cp -r <pack> /tmp/fresh-pack
cd /tmp/fresh-pack
python3 scripts/inventory.py <postfiatd-at-0085a1f> > /tmp/fresh-inv.log
diff outputs/inventory.log /tmp/fresh-inv.log   # byte-identical
python3 scripts/run_drill.py > /tmp/fresh-drill.log; echo exit=$?
# exit=0, DRILL_SUMMARY pass=17 fail=0, DRILL: OK
# verdict lines byte-identical to outputs/drill.log excluding
# date_utc/platform/cc/TIMING measurement lines
python3 scripts/verify_digests.py; echo exit=$?
# exit=0, all SHA256SUMS entries OK, manifest match YES
sha256sum outputs/drill.log outputs/harness.log \
  outputs/harness-run2.log outputs/inventory.log
```

SHA-256 of committed evidence outputs (full 64-char hex):

```
473d91918d69f9b8543d14ef1dc18b61fb34315433fced822e600c4624bafb14  outputs/drill.log
ec879d2d319d53af3d2939c80b2ea490e52d4067d9b4ec8b9a5bc83a43c25b16  outputs/harness.log
26ebab6cab04de4670e3bb026f48afac9e78ca3de358bb9fd49034ed78938445  outputs/harness-run2.log
b7a343de646956bc924a088445954881b55dd3f2ce76af9a208673ef35e636e0  outputs/inventory.log
```

Primary digest = SHA-256 of `SHA256SUMS` itself, recorded in
`manifest.json`; deliberately not embedded here (this file is covered
by `SHA256SUMS`).
