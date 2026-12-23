# Tasarım Dokümanı: Equifax Rewind Tespit Aracı

## Amaç
Araç, Apache Struts 2 (CVE-2017-5638) üzerinden yapılan uzaktan komut
çalıştırma saldırısını ilk istekte yakalamayı hedefler. Equifax olayında
saldırı 76 gün fark edilmemişti; buradaki fikir, aynı saldırıyı daha
başlamadan görünür kılmaktır.

## Mimari

    saldırgan ----> nginx ----> struts (zafiyetli)
    (172.28.0.66)    |              |
                 istek logu     süreç kaydı
              (requests.json)  (processes.json)
                     \            /
                      v          v
                      detector.py
                          |
                       JSON alarm

- Tüm bileşenler dışa kapalı bir Docker ağında çalışır (`internal: true`).
- nginx, isteği struts'a iletir ve `Content-Type` başlığını loga yazar.
- Süreç kaydedici, struts'ta java'nın başlattığı yeni süreçleri izler.
- detector.py bu iki kaydı okur ve kurallara göre alarm üretir.

## Veri kaynakları
| Kaynak | Dosya | Ne içerir |
| --- | --- | --- |
| İstek logu | requests.json | zaman, IP, yöntem, yol, durum, content_type |
| Süreç kaydı | processes.json | zaman, süreç adı, başlatan süreç |

## Tespit kuralları

### Kural 1 — İmza (rule_signature)
    her istek için:
        eğer content_type içinde "%{" veya "${" varsa:
            YÜKSEK alarm ver

Gerekçe:Content-Type başlığı yalnızca verinin türünü belirtir. Normal bir
istekte çalıştırılacak bir OGNL ifadesi (%{...}) bulunmaz. Bu işaret oraya
ancak biri bilerek koyarsa gelir. "%{}" ifadesinin riskli olmasının sebebi, bu yapının içindekini düz metin olarak değil, çalıştırılacak bir ifade olarak algılamasıdır. Örneğin
%{2+2} yazdığımızda Struts bunu 4 yapar; yani düz metin değil, çalıştırılacak
kod gibi işlenir. Bu da uzaktan kod çalıştırma (RCE) saldırılarına kapı açar.
İçeriğin her zaman zararlı olduğunu bilmesek de, bu ifadeyi görmek alarm
oluşturmak için yeterlidir.

### Kural 2 — Uzunluk (rule_length)
    her istek için:
        eğer content_type uzunluğu 100 karakteri aşıyorsa:
            ORTA alarm ver

Gerekçe: Normal bir multipart başlığı, standarda göre en fazla ~100 karakter
olur (önek + 70 karakterlik boundary). Exploit yükü ise yüzlerce karakterdir.
Bu kural, imza işareti gizlense bile anormal uzunluğu yakalar. Burada eşik
değerin seçimi önemlidir. Eşik çok düşük tutulursa, aslında tehdit olmayan
normal istekler de alarm verebilir (false positive). Çok yüksek tutulursa,
gerçek bir saldırı eşiğin altında kalıp kaçabilir (false negative). Ayrıca
başlığın eşik değerin altında olması her zaman güvenli olduğu anlamına
gelmez; eşiği aşmayan daha kısa bir yük ile de exploit çalıştırılabilir.
Bu yüzden uzunluk kuralı tek başına değil, imza ve kabuk kurallarıyla
birlikte anlam taşır.

### Kural 3 — Kabuk (rule_shell)
    her yeni süreç için:
        eğer süreç "bash" veya "sh" ise ve onu başlatan "java" ise:
            KRİTİK alarm ver

Gerekçe: Web sunucusunun işi sayfa sunmaktır; kabuk başlatması için bir
sebep yoktur. Sistemde başka süreçler normal sebeplerle başlayabilir, ama
java'nın kabuk açması beklenmeyen bir durumdur ve saldırının başarılı
olduğunu gösterir.

## Önem dereceleri
| Seviye | Anlamı |
| --- | --- |
| YÜKSEK | Saldırı deneniyor (istek aşaması) |
| ORTA | Şüpheli ama kesin değil |
| KRİTİK | Saldırı başarılı, komut çalıştı |

## Çıktı formatı
Her alarm JSON biçimindedir: zaman damgası, kaynak, kural adı, ATT&CK teknik
kimliği, önem derecesi, kanıt (ilgili satır).

## Bilinen sınırlamalar
- Süreç kaydedici aralıklı (1 sn) baktığı için çok kısa süren bir süreci
  kaçırabilir. Gerçek ortamda auditd gibi çekirdek seviyesi izleme bunu çözer.
- nginx, Content-Type başlığını varsayılan olarak loglamaz; log formatına elle
  eklendi.
- Uzunluk eşiği (100) yanlış alarm ile kaçırma arasında bir dengedir; farklı
  ortamlarda ayarlanması gerekebilir.
- Trafik şifreliyse log, şifrenin çözüldüğü noktada tutulmalıdır.