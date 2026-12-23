# Equifax Rewind

2017 Equifax ihlalini (CVE-2017-5638, Apache Struts 2) izole bir laboratuvarda
canlandıran ve saldırıyı ilk istekte yakalamayı hedefleyen bir tespit aracı.

> Yalnızca eğitim amaçlıdır. Lab zafiyetli yazılım içerir; dışa kapalı Docker
> ağında çalışır, internete açmayın.

## Gereksinimler
- Docker ve Docker Compose
- Python 3.10+

## Çalıştırma
1. Laboratuvarı başlat:
       cd lab
       docker compose up -d
2. Süreç kaydediciyi başlat (repo kökünden):
       python3 detector/process_recorder.py --output lab/logs/processes.json &
3. Saldırıyı bir kez çalıştır. Hazır S2-045 yükü vulhub deposundan alınmıştır
   (bkz. Kaynaklar); komut olarak zararsız `id` kullanılır.
4. Aracı çalıştır:
       python3 detector/detector.py --input lab/logs/requests.json --proc lab/logs/processes.json

## Kuralların mantığı
| Kural | Bakar | Önem | Neden |
| --- | --- | --- | --- |
| İmza | content_type'ta %{ veya ${ | YÜKSEK | Normal başlıkta OGNL ifadesi olmaz |
| Uzunluk | content_type > 100 karakter | ORTA | Exploit yükü anormal uzundur |
| Kabuk | java'nın başlattığı bash/sh | KRİTİK | Web sunucusu kabuk açmaz |

Ayrıntılı tasarım ve sözde kod için docs/tasarim.md.

## Testler
    python3 -m unittest discover -s tests -v

## Bilinen sınırlamalar
docs/tasarim.md içindeki "Bilinen sınırlamalar" bölümüne bakınız.

## Kaynaklar
- Apache Struts S2-045: https://cwiki.apache.org/confluence/display/WW/S2-045
- vulhub S2-045 lab ve PoC: https://github.com/vulhub/vulhub/tree/master/struts2/s2-045
- ABD Temsilciler Meclisi, The Equifax Data Breach (2018)