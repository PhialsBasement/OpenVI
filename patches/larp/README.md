# larp: load converted archives (rpf9 identity)

`0001-rpf9-identity.patch` makes larp apply the two exe patches converted archives need
(`openvi/rpf9_patch.py`: archive signature check returns 1, table cipher becomes the identity) **in
memory**, before the title runs. Needed under larp: an exe patched on disk has a different hash, and larp
then places none of its hooks, so the game does not boot.

The patches are applied only when the game folder holds the marker file `rpf9-identity` (create it after
`rpf9_patch.py toc-all` has converted the archives; `revert_addon.sh --all` removes it), and only for the
build larp has hooks for (Xbox 1.0.2.1). Each patch checks the original bytes before writing.

Base: larp-linux commit `cfb6663af7df6731534f1a80d1544ef9d1b17ddd`.

    cd larp-linux && git apply --3way /path/to/OpenVI/patches/larp/0001-rpf9-identity.patch
