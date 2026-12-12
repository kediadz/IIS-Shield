# IIS-Shield

[English Documentation (README.md)](README.md)

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B%20%7C%207%2B-blue.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Safety: Read-Only](https://img.shields.io/badge/Safety-100%25%20Salt%20Okunur-brightgreen.svg)]()

## SCRIPT

Bu depodaki `Invoke-IISShield.ps1` dosyasını inceleyin.

## AÇIKLAMA

**IIS-Shield**, **IIS, ASP.NET, Microsoft Exchange Server veya Office Online Server (OOS)** çalıştıran Windows Server ortamları için sıfır etkili ve **%100 salt okunur (read-only)** bir PowerShell güvenlik değerlendirme ve tehdit avcılığı (threat hunting) aracıdır.

**Purple Knight** ve **PingCastle** araçlarının güvenlik puanlama ve yönetici raporlama yaklaşımından ilham alan IIS-Shield; sunucuları **CVE-2026-142748 (NemesIIS)**, **CVE-2026-105519 (IIS Out-of-Band)**, **iis2bleed** ve **ARTEX** saldırı kampanyalarına karşı hızlıca denetler.

Bu script aşağıdaki yetenekleri sunar:

* **Güvenlik Skoru ve Risk Notu (0–100 / A–F):** Sunucuyu dört ana güvenlik sütununda puanlar:
  1. **Yama ve Yeniden Başlatma Durumu (`Patch & Reboot Posture`):** Aralık 2026 `.NET Framework` ve `IIS OOB` güvenlik KB'lerini, işletim sistemi Build/UBR seviyesini, bekleyen yeniden başlatma (Pending Reboot) anahtarlarını ve yamadan *sonra* tam sistem yeniden başlatması yapılıp yapılmadığını doğrular (`iisreset` yeterli değildir).
  2. **Çalışma Zamanı ve Süreç Bütünlüğü (`Runtime & Process Integrity`):** Canlı `w3wp.exe` alt süreçlerini, dışa dönük/yanal TCP bağlantılarını (loopback/APIPA/RFC1918 gürültüsünü filtreleyerek), Security Event ID `4688` / Sysmon Event ID `1` (`w3wp.exe -> vbc.exe / cmd / keşif / ARTEX / Potato` zincirleri) kayıtlarını ve `w3wp.exe` çökme günlüklerini (Application `1000` ve WAS `5002/5009/5011`) denetler.
  3. **Kalıcılık ve Sıkılaştırma (`Persistence & Hardening`):** Bilinen istismar sonrası araç kalıntılarını (`gp.exe`, `netsvc`, `PrintSpoofer`, `GodPotato`, `sh.aspx`), IIS/Exchange/OOS web köklerindeki son değişen `.aspx/.ashx/.asmx` dosyalarını, `Temporary ASP.NET Files` (`App_Web_*.dll`) derlemelerini, şüpheli Windows Defender istisnalarını ve statik `machineKey` tanımlarını (güvenli şekilde maskeleyerek) tespit eder.
  4. **İstismar Log Analizi (`Exploit Forensics`):** Tüm IIS ve HTTPERR log dizinlerini (`applicationHost.config` üzerinden, farklı disklerde olsalar bile) otomatik keşfeder, canlı logları kilitlemeden (`FileShare.ReadWrite`) satır satır okur ve `#Fields:` başlığını sağdan çözümleyerek bozuk exploit URL'lerinde bile gerçek HTTP durum kodunu (`200` / `400` / `401` / `404`), yanıt boyutunu, işlem süresini ve `X-Forwarded-for` kaynak IP'sini hatasız çıkarır.
* **Eyleme Dönüştürülebilir Raporlama ve SOC/WAF Teslimi:**
  * İnternet bağlantısı gerektirmeden çalışan, arama ve seviye filtrelemeli **etkileşimli HTML Yönetici Panosu** ve Firewall/WAF ekibine doğrudan verilebilecek **Tespit Edilen Kaynak IP Özeti** üretir.
  * SIEM/Excel takibi için yapılandırılmış **CSV çıktısı** oluşturur.
  * Loglarda saldırı imzası yakalandığında kırpılmamış ham satırları `#Fields:` başlığıyla otomatik olarak **`*_RawEvidence.txt`** dosyasına kaydeder.

## GEREKSİNİMLER

* Windows Server 2016, 2019, 2022 veya 2025 *(destek dışı Server 2012/R2 sistemleri otomatik tespit edip uyarır)*
* Windows PowerShell `5.1` veya PowerShell `7+` *(Harici modül gerektirmez)*
* **Yerel Yönetici (Local Administrator)** yetkisi (`Security 4688` ve `applicationHost.config` okuması için gereklidir)

## ÜRETİM ORTAMI GÜVENLİK TASARIMI

* **%100 Salt Okunur:** Sunucu servislerinde, IIS yapılandırmasında, Registry anahtarlarında veya mevcut dosyalarda hiçbir değişiklik yapmaz.
* **Düşük Kaynak Kullanımı:** Çalışma süresince kendi işlemci önceliğini `BelowNormal` seviyesine indirir, işlem bitiminde eski haline döndürür.
* **Kilitsiz Log Okuma:** Çok gigabaytlı canlı IIS loglarını `FileShare.ReadWrite` streaming yöntemiyle okuyarak IIS yazım kilidi veya RAM artışı oluşturmaz.

## İSTEĞE BAĞLI PARAMETRELER

* `-Mode` => Çalışma modunu belirler:
  * `Interactive` *(Varsayılan)*: Etkileşimli konsol menüsünü açar.
  * `Fast`: Yama/reboot, canlı süreç/ağ, Event Log, WebShell, Defender ve `machineKey` kontrolü (~15–45 sn).
  * `LogsOnly`: Sadece yüksek hızlı IIS & HTTPERR log avcılığı, Saldırgan IP özeti ve ham kanıt çıkarımı.
  * `Deep`: Tam kapsamlı denetim (`Fast` + `LogsOnly`).
* `-LookbackDays` => Event Log, dosya değişiklikleri ve IIS/HTTPERR logları için geriye dönük tarama gün sayısı (`1`–`90`, varsayılan: `5`).
* `-FrontEndOnly` => Exchange gibi yoğun sunucularda hız kazanmak için IIS log taramasını yalnızca `W3SVC1` (front-end) dizinleriyle sınırlar.
* `-ExtraLogPaths` => Otomatik keşfedilen dizinlere ek olarak taranacak özel log yolları.
* `-OutputDir` => HTML, CSV ve ham kanıt dosyalarının kaydedileceği klasör (varsayılan: `%TEMP%\IIS-Shield`).
* `-NoReportFile` => Diske hiçbir dosya yazmadan sonuçları yalnızca ekrana basar.

## KULLANIM ÖRNEKLERİ

**1. Etkileşimli Menü (İlk çalıştırma için önerilir)**
```powershell
.\Invoke-IISShield.ps1
```

**2. Hızlı Yama ve Sistem Sağlık Denetimi (~30 saniye)**
```powershell
.\Invoke-IISShield.ps1 -Mode Fast -LookbackDays 5
```

**3. Hızlı Front-End IIS Log Tehdit Avı ve SOC Kanıt Çıkarımı**
```powershell
.\Invoke-IISShield.ps1 -Mode LogsOnly -LookbackDays 4 -FrontEndOnly
```

**4. Özel Çıktı Klasörlü Tam Derin Denetim**
```powershell
.\Invoke-IISShield.ps1 -Mode Deep -LookbackDays 7 -OutputDir "C:\AuditReports"
```

**5. Diske Hiç Yazmadan Salt Ekran Kontrolü**
```powershell
.\Invoke-IISShield.ps1 -Mode Fast -NoReportFile
```

## ÜRETİLEN ÇIKTILAR

`-NoReportFile` verilmediği sürece `-OutputDir` altında şu dosyalar oluşur:

1. `IIS-Shield_<SUNUCU>_<ZAMAN>.html` — 0–100 skorlu, A–F notlu, kategori dağılımlı, saldırgan IP tablolu ve çözüm önerili etkileşimli HTML rapor.
2. `IIS-Shield_<SUNUCU>_<ZAMAN>.csv` — Toplu analiz veya çağrı/kayıt sistemleri için yapılandırılmış CSV raporu.
3. `IIS-Shield_<SUNUCU>_<ZAMAN>_RawEvidence.txt` — Yalnızca loglarda istismar imzası bulunduğunda otomatik oluşur; adli doğrulama ve SOC paylaşımı için kırpılmamış ham log satırlarını içerir.

## ÖRNEK ÇIKTILAR

![Yönetici Panosu](Images/dashboard-sample.png)

![Konsol Çıktısı](Images/console-sample.png)

## NOTLAR VE SORUMLULUK REDDİ

* `Event ID 4688` kayıtlarında `ARTEX` ve istismar sonrası komut satırlarının tam görülebilmesi için GPO üzerinde **"Include command line in process creation events"** ayarının açık olması veya **Sysmon** kurulu olması önerilir.
* Yoğun trafikli Exchange sunucularında yerel Security günlüğü hızlı dolup dönebileceği için yerel sonuçları merkezi SIEM/EDR kayıtlarıyla birlikte değerlendirin.
* Bu araç MIT Lisansı kapsamında "olduğu gibi" sunulmaktadır ve yalnızca yetkili savunma amaçlı güvenlik denetimleri ile olay müdahalesi için kullanılmalıdır.
