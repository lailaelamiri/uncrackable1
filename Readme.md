# Rapport d'analyse statique — OWASP UnCrackable Level 1

## Informations generales

| Champ | Valeur |
|---|---|
| Date d'analyse | 20 avril 2026 |
| APK analyse | `UnCrackable-Level1.apk` |
| Version | 1.0 (versionCode: 1) |
| Package | `owasp.mstg.uncrackable1` |
| Provenance | OWASP MASTG — APK pedagogique autorise |
| Source | https://github.com/OWASP/owasp-mastg |
| Hash SHA-256 | `1DA8BF57D266109F9A07C01BF7111A1975CE01F190B9D914BCD3AE3DBEF96F21` |
| Taille | 66 651 octets (~65 KB) |
| Outils utilises | JADX GUI v1.5.5, dex2jar v2.4, JD-GUI v1.6.6 |

---

## Resume executif

Cette analyse statique a revele 4 vulnerabilites dans l'application OWASP UnCrackable Level 1.

Les principales preoccupations concernent la presence d'une cle AES hardcodee directement dans le bytecode, une verification du mot de passe entierement effectuee cote client, et la configuration `allowBackup="true"` qui expose les donnees locales de l'application.

Le niveau de risque global est evalue comme **ELEVE**.

Actions prioritaires recommandees :

1. Ne jamais stocker de secrets cryptographiques dans le code — utiliser Android Keystore
2. Deplacer toute logique de verification d'authentification cote serveur
3. Desactiver `android:allowBackup` en production
4. Supprimer les logs de debug avant la mise en production

---

## Environnement de travail

```
C:\S2\programmation mobile\APK-Analysis\
    UnCrackable-Level1.apk    (APK original)
    manifest_raw.bin          (manifeste binaire extrait)
    app.jar                   (JAR converti depuis classes.dex)
    dex_out\
        classes.dex           (bytecode extrait)
```

---

## Task 1 — Verification de l'APK

Verification de la signature ZIP (magic bytes) :

```powershell
Get-Content -Path .\UnCrackable-Level1.apk -Encoding Byte -TotalCount 4 |
    ForEach-Object { "{0:X2}" -f $_ }
```

Resultat obtenu :
```
50
4B
03
04
```

Les octets `50 4B 03 04` correspondent a la signature `PK` d'une archive ZIP valide. L'APK est bien forme.

Contenu de l'APK :

```
AndroidManifest.xml
META-INF/CERT.RSA
META-INF/CERT.SF
META-INF/MANIFEST.MF
classes.dex
res/layout/activity_main.xml
res/menu/menu_main.xml
res/mipmap-hdpi-v4/ic_launcher.png
res/mipmap-mdpi-v4/ic_launcher.png
res/mipmap-xhdpi-v4/ic_launcher.png
res/mipmap-xxhdpi-v4/ic_launcher.png
res/mipmap-xxxhdpi-v4/ic_launcher.png
resources.arsc
```

---

## Task 2 — Provenance de l'APK

Option utilisee : **Option A — APK fourni (source OWASP)**

| Champ | Valeur |
|---|---|
| Nom | `UnCrackable-Level1.apk` |
| Provenance | OWASP Mobile Security Testing Guide (MASTG) |
| Usage | APK concu pour les labs de securite Android |
| Taille | 66 651 octets |

---

## Task 3 — Analyse du AndroidManifest.xml avec JADX GUI

Ouverture de l'APK dans JADX GUI v1.5.5 via `File > Open file...`.

Contenu du manifeste (`resources > AndroidManifest.xml`) :

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    android:versionCode="1"
    android:versionName="1.0"
    package="owasp.mstg.uncrackable1">

    <uses-sdk
        android:minSdkVersion="19"
        android:targetSdkVersion="28"/>

    <application
        android:theme="@style/AppTheme"
        android:label="@string/app_name"
        android:icon="@mipmap/ic_launcher"
        android:allowBackup="true">

        <activity
            android:label="@string/app_name"
            android:name="sg.vantagepoint.uncrackable1.MainActivity">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>

    </application>
</manifest>
```

### Identification de l'application

| Champ | Valeur |
|---|---|
| Package | `owasp.mstg.uncrackable1` |
| versionName | `1.0` |
| versionCode | `1` |
| minSdkVersion | `19` (Android 4.4 KitKat) |
| targetSdkVersion | `28` (Android 9 Pie) |

### Permissions demandees

Aucune permission `uses-permission` declaree. L'application ne demande pas d'acces aux ressources sensibles du systeme (camera, contacts, localisation, stockage).

### Composants identifies

| Type | Nom complet | Exported | Raison |
|---|---|---|---|
| Activity | `sg.vantagepoint.uncrackable1.MainActivity` | Oui (implicite) | Presence d'un `intent-filter` MAIN/LAUNCHER |

### Configurations sensibles

| Attribut | Present | Niveau de risque |
|---|---|---|
| `android:debuggable="true"` | Non | Aucun |
| `android:allowBackup="true"` | **OUI** | Moyen |
| `android:usesCleartextTraffic="true"` | Non | Aucun |
| `android:exported` explicite | Non declare | Faible |

---

## Task 4 — Recherche de chaines sensibles

Recherches effectuees dans JADX GUI via `Navigation > Search text` (Ctrl+Shift+F).

| Terme recherche | Resultat | Localisation | Risque |
|---|---|---|---|
| `http` | Rien trouve | — | Aucun |
| `https` | Rien trouve | — | Aucun |
| `secret` | Rien trouve | — | Aucun |
| `password` | Rien trouve | — | Aucun |
| `Base64` | Chaine chiffree hardcodee | `sg.vantagepoint.uncrackable1.a` | Eleve |
| `AES` | Algorithme de chiffrement | `sg.vantagepoint.a.a` | Eleve |
| `Log.d` | Log de debug en production | `sg.vantagepoint.uncrackable1.a` | Moyen |
| `8d127684` | Cle AES en hexadecimal | `sg.vantagepoint.uncrackable1.a` | Eleve |

Code source de la classe `sg.vantagepoint.uncrackable1.a` trouve dans JADX :

```java
public class a {
    public static boolean a(String str) {
        byte[] bArrA;
        byte[] bArr = new byte[0];
        try {
            bArrA = sg.vantagepoint.a.a.a(
                b("8d127684cbc37c17616d806cf50473cc"),
                Base64.decode("5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=", 0)
            );
        } catch (Exception e) {
            Log.d("CodeCheck", "AES error:" + e.getMessage());
            bArrA = bArr;
        }
        return str.equals(new String(bArrA));
    }
}
```

---

## Task 5 — Conversion DEX en JAR avec dex2jar

### Extraction du fichier DEX

```powershell
$apkPath = "C:\S2\programmation mobile\APK-Analysis\UnCrackable-Level1.apk"
$outDir  = "C:\S2\programmation mobile\APK-Analysis\dex_out"

Add-Type -Assembly System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($apkPath)
$zip.Entries | Where-Object { $_.Name -like "classes*.dex" } | ForEach-Object {
    [System.IO.Compression.ZipFileExtensions]::ExtractToFile(
        $_, "$outDir\$($_.Name)", $true)
}
$zip.Dispose()
```

Resultat :

```
Mode          LastWriteTime    Length  Name
-a----  1/1/1980  12:00 AM      5528  classes.dex
```

### Conversion avec dex2jar

```powershell
cd "C:\dex-tools-v2.4"
.\d2j-dex2jar.bat "C:\S2\programmation mobile\APK-Analysis\dex_out\classes.dex" `
    -o "C:\S2\programmation mobile\APK-Analysis\app.jar"
```

Resultat :
```
dex2jar classes.dex -> app.jar
```

Conversion reussie. Le fichier `app.jar` est genere et pret pour l'analyse dans JD-GUI.

---

## Task 6 — Comparaison JADX GUI vs JD-GUI

### Capture d'ecran JD-GUI

La capture ci-dessous montre `app.jar` ouvert dans JD-GUI, avec la classe `sg.vantagepoint.a.a` affichant le code AES de dechiffrement :

<img width="939" height="574" alt="image" src="https://github.com/user-attachments/assets/be1c7010-9298-4a60-8d47-82123691662c" />


Code visible dans JD-GUI (`sg.vantagepoint.a` > `a.class`) :

```java
package sg.vantagepoint.a;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public class a {
    public static byte[] a(byte[] paramArrayOfby...) {
        SecretKeySpec secretKeySpec = new SecretKeySpec(...);
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(2, secretKeySpec);
        return cipher.doFinal(paramArrayOfbyte2);
    }
}
```

### Tableau comparatif

| Aspect | JADX GUI | JD-GUI |
|---|---|---|
| Structure affichee | APK complet (Manifest, ressources, code) | Uniquement les classes Java |
| AndroidManifest | Decode et lisible directement | Non disponible |
| Ressources (strings.xml, layouts) | Accessibles et lisibles | Non disponibles |
| Noms de variables | Detailles (`str`, `bArr`, `bArrA`) | Generiques (`paramArrayOfby...`) |
| Obfuscation | Tente de reconstruire le contexte | Conserve les noms obfusques tels quels |
| Workflow | Tout en un — ouvre l'APK directement | Necessite dex2jar au prealable |
| Verification croisee | Reference principale | Confirmation secondaire utile |

### Conclusion

JADX GUI est l'outil le plus complet pour l'analyse statique Android. Il decode le manifeste, les ressources et le code source en une seule etape. JD-GUI reste utile comme verification croisee du code Java decompile, mais ne donne acces ni aux ressources Android ni au manifeste, ce qui le rend insuffisant seul pour un audit complet.

---

## Constats detailles

---

### Constat #1 : Cle AES hardcodee dans le bytecode

**Severite : ELEVEE**

**Description :** La cle de chiffrement AES est directement ecrite en clair dans le code source de la classe `sg.vantagepoint.uncrackable1.a`. Elle est encodee en hexadecimal et convertie en tableau de bytes a l'execution. N'importe quel analyste disposant de JADX peut la lire en quelques secondes.

**Localisation :** `sg.vantagepoint.uncrackable1.a` > methode `a(String str)`

**Valeur de la cle :**
```
8d127684cbc37c17616d806cf50473cc
```

**Texte chiffre (Base64) :**
```
5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=
```

**Mot de passe recupere par dechiffrement :**
```
I want to believe
```
<img width="361" height="683" alt="Screenshot 2026-04-20 094007" src="https://github.com/user-attachments/assets/3a81cc6b-a542-425c-9b9d-eaf31d44ffb2" />

**Impact potentiel :** Un attaquant peut recuperer le secret de l'application sans executer celle-ci, uniquement par analyse statique du bytecode.

**Remediation recommandee :** Ne jamais stocker de secrets cryptographiques dans le code. Utiliser Android Keystore pour stocker les cles. Effectuer la verification cote serveur plutot que cote client.

---

### Constat #2 : Verification du mot de passe entierement cote client

**Severite : ELEVEE**

**Description :** La logique de verification du mot de passe est implementee localement dans la methode `a(String str)`. L'application compare la saisie utilisateur avec le resultat d'un dechiffrement AES effectue sur l'appareil. Un attaquant peut contourner cette verification par instrumentation (Frida) ou par patching du bytecode, sans meme connaitre le mot de passe.

**Localisation :** `sg.vantagepoint.uncrackable1.a` > methode `a(String str)`

**Impact potentiel :** Contournement complet de l'authentification sans connaitre le secret.

**Remediation recommandee :** Deplacer toute logique de verification sur un serveur distant. Le client envoie la saisie, le serveur valide et repond par un token de session.

---

### Constat #3 : `android:allowBackup="true"`

**Severite : MOYENNE**

**Description :** L'attribut `allowBackup` est active dans le manifeste. Cela permet a un utilisateur ou attaquant ayant acces physique a l'appareil d'extraire les donnees privees de l'application via `adb backup` sans avoir besoin de root.

**Localisation :** `AndroidManifest.xml` > element `<application>`

**Commande d'exploitation :**
```bash
adb backup -noapk owasp.mstg.uncrackable1
```

**Impact potentiel :** Extraction de fichiers internes, bases de donnees SQLite, SharedPreferences contenant potentiellement des donnees sensibles.

**Remediation recommandee :** Definir `android:allowBackup="false"` dans le manifeste pour toute application manipulant des donnees sensibles.

---

### Constat #4 : Log de debug en production

**Severite : MOYENNE**

**Description :** La methode `a(String str)` utilise `Log.d()` pour journaliser les erreurs AES. Les logs de niveau DEBUG sont visibles via `adb logcat` sur tout appareil connecte en mode developpeur, sans necessiter de privileges particuliers.

**Localisation :** `sg.vantagepoint.uncrackable1.a` > methode `a(String str)`

**Code concerne :**
```java
Log.d("CodeCheck", "AES error:" + e.getMessage());
```

**Impact potentiel :** Fuite d'informations sur les erreurs internes de l'application, facilitant le reverse engineering et le debogage par un attaquant.

**Remediation recommandee :** Conditionner tous les logs a `BuildConfig.DEBUG` :
```java
if (BuildConfig.DEBUG) {
    Log.d("CodeCheck", "AES error:" + e.getMessage());
}
```
Ou utiliser ProGuard pour supprimer automatiquement les appels `Log.d` en build release.

---

## Annexes

### A. Permissions demandees

Aucune permission `uses-permission` declaree dans le manifeste.

### B. Composants exportes

| Type | Nom | Exported | Attribut explicite |
|---|---|---|---|
| Activity | `sg.vantagepoint.uncrackable1.MainActivity` | Oui (implicite via intent-filter) | Non declare |

Note : Depuis Android 12 (API 31), l'attribut `android:exported` doit etre declare explicitement pour tout composant possedant un `intent-filter`. Son absence est une non-conformite aux bonnes pratiques actuelles.

### C. Synthese des risques

| # | Constat | Severite | Priorite de remediation |
|---|---|---|---|
| 1 | Cle AES hardcodee | Elevee | Immediate |
| 2 | Verification cote client | Elevee | Immediate |
| 3 | allowBackup active | Moyenne | Avant mise en production |
| 4 | Log de debug en production | Moyenne | Avant mise en production |

### D. Commandes utilisees

```powershell
# Verification magic bytes
Get-Content -Path .\UnCrackable-Level1.apk -Encoding Byte -TotalCount 4 |
    ForEach-Object { "{0:X2}" -f $_ }

# Hash SHA-256
Get-FileHash -Algorithm SHA256 .\UnCrackable-Level1.apk

# Extraction DEX
$zip = [System.IO.Compression.ZipFile]::OpenRead($apkPath)
$zip.Entries | Where-Object { $_.Name -like "classes*.dex" } | ForEach-Object {
    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($_, ".\dex_out\$($_.Name)", $true)
}

# Conversion DEX vers JAR
.\d2j-dex2jar.bat ".\dex_out\classes.dex" -o ".\app.jar"

# Dechiffrement AES (demonstration pedagogique)
$keyHex    = "8d127684cbc37c17616d806cf50473cc"
$cipherB64 = "5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc="
$keyBytes  = [byte[]]@(for($i=0; $i -lt $keyHex.Length; $i+=2) {
    [Convert]::ToByte($keyHex.Substring($i,2), 16) })
$cipherBytes = [Convert]::FromBase64String($cipherB64)
$aes = [System.Security.Cryptography.Aes]::Create()
$aes.Mode    = [System.Security.Cryptography.CipherMode]::ECB
$aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
$aes.Key     = $keyBytes
$decryptor   = $aes.CreateDecryptor()
$result      = $decryptor.TransformFinalBlock($cipherBytes, 0, $cipherBytes.Length)
[System.Text.Encoding]::UTF8.GetString($result)
# Resultat : I want to believe
```

---

*Rapport produit dans un cadre strictement pedagogique. Aucune exploitation reelle n'a ete effectuee.*
