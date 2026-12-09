"""Content type of an RPF9 member from its decoded head and its table resource version.

Resources carry no magic; their type is byte 16 of the table's resource location record (V kept it
in the RSC7 header). Only versions with solid evidence get a label; the rest show as res.v<N>.
Parsed-resource PSO ('0DRP' tag at +0x10) shows as pres.v<N>.
"""
import re

RESOURCE_LABELS = {
    5: 'texdict',    # textures.rpf; hud_textures, loading_screen_NN
    15: 'bvh',       # 15/16/17 only occur in the *_bvh4 packs (setup2 GROUP_BVH_RPFS)
    16: 'bvh',
    17: 'bvh',
    67: 'clipdict',  # anim.rpf; *_clip, cin@...
    72: 'ptfx',      # scr_story0_*, anm_* particle dictionaries
    89: 'script',    # story000_script.rpf: the 745 story scripts
}
PARSED_RESOURCE_TAG = b'0DRP'
RESOURCE_TAG_OFFSET = 0x10
MAGICS = [
    (b'9FPR', 'rpf9'), (b'PSIN', 'pso'), (b'PSCH', 'pso'), (b'ADAT', 'adat'), (b'KB2', 'bink2'),
    (b'RBF0', 'rbf'), (b'GFX', 'gfx'), (b'DDS ', 'dds'), (b'\x89PNG', 'png'), (b'OggS', 'ogg'),
    (b'RIFF', 'riff'),
]
BOM = b'\xef\xbb\xbf'
XML_ROOT = re.compile(rb'<([A-Za-z_][\w.:-]*)')
TEXT_BYTES = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}
MIN_TEXT_SHARE = 0.95


def resource_type(head, version):
    if head[RESOURCE_TAG_OFFSET:RESOURCE_TAG_OFFSET + 4] == PARSED_RESOURCE_TAG:
        return f'pres.v{version}'
    return RESOURCE_LABELS.get(version, f'res.v{version}')


def xml_root(text):
    """Root element name, skipping the declaration, comments and processing instructions."""
    for match in XML_ROOT.finditer(text):
        return match.group(1).decode('latin-1')
    return ''


def is_text(head):
    return bool(head) and sum(b in TEXT_BYTES for b in head) >= MIN_TEXT_SHARE * len(head)


def content_type(head, resource_version=None):
    if resource_version is not None:
        return resource_type(head, resource_version)
    for magic, label in MAGICS:
        if head.startswith(magic):
            return label
    text = head[len(BOM):] if head.startswith(BOM) else head
    if text.lstrip().startswith(b'<') and is_text(text):
        root = xml_root(re.sub(rb'<[?!][^>]*>', b'', text))
        return f'xml:{root}' if root else 'xml'
    if is_text(text):
        return 'text'
    if not head:
        return 'empty'
    return 'bin:' + head[:4].hex()
