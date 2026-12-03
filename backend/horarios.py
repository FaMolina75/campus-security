"""Intersección de horarios semanales, sin inferir días desconocidos."""
import re
import unicodedata


def interpretar(texto):
    if not isinstance(texto,str): return None
    s=''.join(c for c in unicodedata.normalize('NFD',texto.lower()) if not unicodedata.combining(c))
    patron=r'\b(lun(?:es)?|mar(?:tes)?|mie(?:rcoles)?|jue(?:ves)?|vie(?:rnes)?|sab(?:ados?)?|dom(?:ingos?)?)\b'
    mapa={'lun':0,'mar':1,'mie':2,'jue':3,'vie':4,'sab':5,'dom':6}
    dias={mapa[m.group(0)[:3]] for m in re.finditer(patron,s)}
    rango=re.search(patron+r'\s+a\s+'+patron,s)
    if rango:
        primero,ultimo=(mapa[x[:3]] for x in rango.groups())
        if primero>ultimo:return None
        dias.update(range(primero,ultimo+1))
    horas=re.findall(r'(?<!\d)(\d{1,2}):(\d{2})(?!\d)',s)
    if not dias or len(horas)!=2:return None
    if any(int(h)>23 or int(m)>59 for h,m in horas):return None
    inicio,fin=[int(h)*60+int(m) for h,m in horas]
    if inicio>=fin:return None
    return dias,inicio,fin


def se_cruzan(a,b):
    uno,dos=interpretar(a),interpretar(b)
    if uno is None or dos is None:return None
    return bool(uno[0]&dos[0]) and uno[1]<dos[2] and dos[1]<uno[2]
