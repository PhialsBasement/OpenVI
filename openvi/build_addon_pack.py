"""Build an add-on vehicle as its own dlclist pack: a folder pack the game mounts before the level.

How the game takes it in (docs/ADDON.md):
  - common.rpf's data/dlclist.xml (read as commoncrc:/data/dlclist.xml) lists the pack folder
    (patch_stock_member.py dlclist); the game reads it during init, before any level load;
  - a listed pack's GROUP_EARLY_ON group runs right then (sub_141E405F0 with the init flag), after its
    content.xml registers the change set (sub_142757320);
  - the change set mounts our two archives, so our vehicle index is registered before the core pack's
    and is the one the Vehicles store reads (build_vehicle_clone).

Writes OUT/pack/NEW/:
  setup2.xml, content.xml, changesets/ccs_NEW_vehicle.meta
  data/vehicles/NEW_metadata.rpf, levels/americas/vehicles/vehicles_NEW.rpf   (build_vehicle_clone)

usage: build_addon_pack.py DONOR NEW OUT     (e.g. ambulance myvan out)
"""
import os
import sys

import build_vehicle_clone

BOM = '\ufeff'   # the stock setup2.xml and content.xml start with one
PACK_PATH = 'G:/pack/%s'   # the dlclist Path: no trailing slash (the game adds "/setup2.xml")

SETUP2 = BOM + '''<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<SSetupData>
  <deviceName>{new}</deviceName>
  <datFile>content.xml</datFile>
  <timeStamp />
  <nameHash>{new}</nameHash>
  <contentChangeSets />
  <contentChangeSetGroups>
    <Item>
      <NameHash>GROUP_EARLY_ON</NameHash>
      <ContentChangeSets>
        <Item>{new}_vehicle</Item>
      </ContentChangeSets>
    </Item>
  </contentChangeSetGroups>
  <startupScript />
  <type>EXTRACONTENT_LEVEL_PACK</type>
  <order value="1" />
  <minorOrder value="0" />
  <dependencyPackHash />
  <requiredVersion />
  <subPackCount value="0" />
  <platformDataUnderRoot value="false" />
</SSetupData>
'''

CONTENT = BOM + '''<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<CDataFileMgr__ContentDef>
  <contentSets />
  <includedSets />
  <includedChangesets>
    <Item>
      <loadPath>$(root)/changesets/ccs_{new}_vehicle.meta</loadPath>
      <changesetIncludeFlags>kDefault</changesetIncludeFlags>
    </Item>
  </includedChangesets>
</CDataFileMgr__ContentDef>
'''

# Same form as the core pack's ccs_core_vehicle.meta, but on $(root): for a PT_FOLDER pack $(root) is the
# pack folder ("NEW:/"), while $(target) is "NEW_platform:/", a device only mounted for packs with an
# xbsx/ platform folder (sub_142758440), so $(target) paths resolve to nothing (seen in a running game).
CHANGESET = '''<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<CDataFileMgr__ContentChangeSetDef>
  <id>{new}_vehicle</id>
  <registrationGroup></registrationGroup>
  <associatedMap></associatedMap>
  <fileList>
    <Item>
      <filename>$(root)/data/vehicles/{new}_metadata.rpf</filename>
      <flags>Persistent</flags>
    </Item>
    <Item>
      <filename>$(root)/levels/americas/vehicles/vehicles_{new}.rpf</filename>
      <flags>Persistent</flags>
    </Item>
  </fileList>
  <flags>Default</flags>
  <mapAddAtPhase value="0" />
  <mapRemoveAtPhase value="0" />
</CDataFileMgr__ContentChangeSetDef>
'''


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\r\n') as f:
        f.write(text)


def main(donor, new, out):
    pack = os.path.join(out, 'pack', new)
    build_vehicle_clone.main(donor, new, pack)
    write(os.path.join(pack, 'setup2.xml'), SETUP2.format(new=new))
    write(os.path.join(pack, 'content.xml'), CONTENT.format(new=new))
    write(os.path.join(pack, 'changesets', 'ccs_%s_vehicle.meta' % new), CHANGESET.format(new=new))
    print('pack written to %s; list it with: patch_stock_member.py dlclist INSTALL/common.rpf %s'
          % (pack, PACK_PATH % new))


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    main(*sys.argv[1:4])
