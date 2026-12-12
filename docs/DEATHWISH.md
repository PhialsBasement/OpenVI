# Deathwish: a new ending for billionairefinale, built with scrcc and scrasm

A worked example of script modding on Xbox 1.0.2.1 under larp. The story's last mission
(`billionairefinale`, `0x76e000`, name hash `0xde343eee`) is cut at the end of its drive, and a new
script written in scrcc takes over:

1. Lucia's focus ends, the player switches to Jason.
2. Jason and Lucia reach a Dodo at the Maroon Key docks with 5 stars: "Go to the location", "Get in the
   plane", "Wait for your companion", "Lose the cops". Fails: Lucia left behind (50 m), plane destroyed.
3. 200 m out the cops are lost (and stay lost), heavy rain starts, and "Take out all targets" points at
   the VDPD, where Camila Fuentes waits in a car with a driver.
4. Camila dead: "Leave the area". 500 m away the finale passes as the brian strand and the credits roll.

## The pieces

| Piece | Where | Job |
|---|---|---|
| `deathwish.scr` | `tools/scrcc/missions/` | the new mission: states, objectives, music, weather, fails |
| finale mod20 | `examples/deathwish/0x76e000_billionairefinale.mod20.sasm` | the stock finale with 30 `; MOD` edits |
| ScriptSwap | `tools/script_swap/` | ViceHook plugin: swaps the finale, starts deathwish, does what scripts can't |
| scrcc | `tools/scrcc/` | compiles `deathwish.scr` to scrasm text ([COMPILER.md](../tools/scrcc/COMPILER.md)) |
| scrasm, vmcheck, scrdec | `tools/` | assemble, check every instruction, decompile the result ([SCRASM.md](../tools/SCRASM.md)) |

The three parts talk through decorators on the player ped, the only channel found that all of them
can read (custom decor keys don't persist; these two do):

| Decor | Value | From → to | Meaning |
|---|---|---|---|
| `0x4c481189` | `0x7777` | finale → deathwish | the drive is over, take over |
| `0x4c481189` | a label hash | deathwish → finale | fail with this reason (`0x714850d5`, `0x8af10312`, `0x2ee1a986`) |
| `0x4c481189` | `0x7778` | ScriptSwap → deathwish | Camila is dead |
| `0x4c481189` | `0x7779` | deathwish → finale | left the area: pass and roll the credits |
| `0x4ae1a221` | 100 + state | deathwish → ScriptSwap | deathwish's state (103 spawning … 108 escaped … 110 done) |

## The finale patch (mod20)

Every edit is marked `; MOD` in the `.sasm`. By purpose:

- **Route:** always the mid (bridge) route, even after a break-up.
- **Release at focus end:** the drive stage ends when Lucia's focus ends (free bit 12 of `u64_290`):
  every scene in the scene array is released (the mission cleanup's loop, `func_163d1` @164bb..@16527),
  Jason and Lucia are unfrozen and detached, action script flags 0-2 go back on, and the stage exit
  `F_28c4f` runs.
- **Back to the law:** `func_172b6` is undone for both (`_SET_POLICE_IGNORE_PED(ped, 0)`, law flag
  `03c06570(ped, 0x11ca4541, 1, 1)`, notify), so the wanted level works.
- **Hand-over:** signal `0x7777`, Jason's tasks cleared, stage state 2, and the switch to ending
  stages 24-27 skipped.
- **State 2** only watches the decor: a reason label fails the mission as `func_160c0` does
  (`s35b000::func_18d77`); `0x7779` sets the strand `u32_208` to brian, so `func_02a45` queues the brian
  ending (`blk16_260`), and passes as the original does at @0111a2: `func_02a45(a0->u64_8, 1)`.

To rebuild it from your own copy: extract `0x76e000.bin` from `story000_script`, then
`build/scrasm "$RPF9_VM_CFG" 0x76e000_billionairefinale.mod20.sasm de343eee.mod.bin`. To port the
edits to another build, disassemble that build's finale with `scrasm_dis` and carry the `; MOD` blocks
across.

## ScriptSwap's part

- Swaps `mods/ScriptSwap/<hash>.mod.bin` over the stock script as it streams in (bytes where it differs
  from `<hash>.orig.bin`), and starts every `mods/ScriptSwap/new/*.bin` as a new script thread.
- At a mission swap it stops the new scripts and restarts them 3 s after the swapped mission's thread
  exists: a script started during the load never ticks.
- Keeps the finale's flipping car (named vehicle `0x4dc4e19c`) moved under the map. Deleting it from
  the finale failed: only the owning script may delete.
- F / pad Y: `TASK_LEAVE_ANY_VEHICLE` for the player and Lucia.
- After the switch, replaces nearby on-foot peds with free copies set to fight the player.
- After the escape (state 108, within 250 m of the VDPD) spawns a Baller ST-D (`baller8`) with a
  `s_m_m_aa_bouncerhigh_00` driver and Camila (`cs_camila_fuentes`) in the back, and signals `0x7778`
  when she dies. Script named-entity lookups work only from the plugin, and spawned peds come in
  invisible, so this part lives here, not in deathwish.

Model keys are `murmur3_h1(name)` (`openvi/rpf9_namehash.py`): `cs_camila_fuentes` gives
`0xebc26226a6ac6c9e`.

## Music

The scripts' cue names don't survive, so cues are picked by where the stock scripts trigger them:

- at the switch: `0x1aa170d2`, billionairepenthouse cue 5, triggered once the player is in the car with
  "Attack the penthouse" (@3cfea);
- after the escape: `0xbcf69c1f`, airportheistscope's cue as the player goes in disguised (@04a37);
- within 1 km of the VDPD: `0x1aa170d2` again.

## Build and install

```
export RPF9_VM_CFG=... RPF9_SCRIPT_ARCHIVE=...      # see the README's Settings
gcc -O2 -o build/scrasm  tools/scrasm.c tools/scrasm_layout.c tools/scrasm_ops.c
gcc -O2 -o build/vmcheck tools/vmcheck.c
python3 tools/scrcc/scrcc.py tools/scrcc/missions/deathwish.scr deathwish.sasm
build/scrasm "$RPF9_VM_CFG" deathwish.sasm deathwish.bin
mkdir -p vm && cp deathwish.bin vm/0x1.bin && build/vmcheck "$RPF9_VM_CFG" vm    # 0 failures
VICEHOOK_SDK=... sh tools/script_swap/build.sh
```

Into larp's `mods/`: `ScriptSwap.asi`, `ScriptSwap/new/deathwish.bin`, `ScriptSwap/de343eee.mod.bin`
and the stock finale as `ScriptSwap/de343eee.orig.bin`. A checkpoint retry reloads the finale and
restarts deathwish; a new `ScriptSwap.asi` needs ViceHook's reload (Insert) or a restart.

## Limits

- Xbox 1.0.2.1 only: positions, hashes and patch offsets are this build's.
- Spawn positions were read in game (the docks spot, the VDPD road at z 2.85); the ground probe native
  returned false every time, so the car's height is fixed.
- The credits hand-over (brian strand, `blk16_260`) follows from the finale's code; check it in game
  if you change the pass.
