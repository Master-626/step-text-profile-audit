"""Generate native FreeCAD AP214 export plus clearly labeled derived controls."""
import json, pathlib, re, sys
import FreeCAD as App
import Part, Import

out=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else 'evidence/generated').resolve()
out.mkdir(parents=True,exist_ok=True)
label='连接板_日本語_가_π'
App.ParamGet('User parameter:BaseApp/Preferences/Mod/Part/STEP').SetString('Scheme','AP214IS')

def make(name, label):
    d=App.newDocument('Demo'); p=d.addObject('Part::Box','Box'); p.Label=label
    p.Length=10; p.Width=20; p.Height=30; d.recompute()
    assert p.Shape.isValid() and abs(p.Shape.Volume-6000)<1e-6
    path=out/name; Import.export([p],str(path)); App.closeDocument(d.Name)
    return path
raw=make('native-unicode.stp',label); ascii_=make('native-ascii.stp','Plate_demo')
raw_text=raw.read_text(encoding='utf-8')
assert "'2;1'" in raw_text and label in raw_text and 'AUTOMOTIVE_DESIGN' in raw_text
# Derived controls are not claims of a native exporter setting or upstream fix.
# Only alter two known string occurrences from this synthetic controlled export.
assert raw_text.count(label)==2
escaped=re.sub(r'[^\x00-\x7f]+',lambda m:'\\X2\\'+m.group().encode('utf-16-be').hex().upper()+'\\X0\\',label)
legacy=out/'derived-escaped.stp'; legacy.write_bytes(raw_text.replace(label,escaped).encode('ascii'))
modern=out/'derived-modern-header.stp'; modern.write_bytes(raw_text.replace("'2;1'","'4;1'",1).encode('utf-8'))

def roundtrip(path):
    d=App.newDocument('ImportCheck'); Import.insert(str(path),d.Name); d.recompute()
    result=[{'label':p.Label,'volume_mm3':round(p.Shape.Volume,6),'valid':p.Shape.isValid(),'solids':len(p.Shape.Solids)} for p in d.Objects if hasattr(p,'Shape') and not p.Shape.isNull()]
    App.closeDocument(d.Name); return result
long_label='甲乙丙丁'*10
long_path=make('native-long-unicode.stp',long_label)
quote_label="Part 'A', rev 2"
quote_path=make('native-ascii-apostrophe.stp',quote_label)
reports={p.name:roundtrip(p) for p in (raw,ascii_,legacy,modern,long_path,quote_path)}
expected={raw.name:label,ascii_.name:'Plate_demo',legacy.name:label,modern.name:label,long_path.name:long_label,quote_path.name:quote_label}
for name,objects in reports.items():
    for obj in objects: obj['source_label']=expected[name]; obj['exact_label_match']=obj['label']==expected[name]
print(json.dumps({'freecad_version':App.Version(),'occt_version':Part.OCC_VERSION,'source_volume_mm3':6000,'roundtrip':reports},ensure_ascii=False,indent=2))
(out/'native-roundtrip.json').write_text(json.dumps({'freecad_version':App.Version()[:3],'occt_version':Part.OCC_VERSION,'source_volume_mm3':6000,'roundtrip':reports},ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
