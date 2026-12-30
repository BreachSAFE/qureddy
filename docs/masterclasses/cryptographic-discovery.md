<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Container image security for beginners

A customer calls support. They need to submit payroll today, but their
browser stops them at an expired certificate warning. The developer
shows you a replacement valid for another three months.

You own the release. Can you tell the customer it’s safe to try again?

A **server certificate** helps a browser check the identity of a website.
It has an [expiry date](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.3).
The browser checks the copy it receives from the site. The developer
checked the copy on the laptop.

QuReddy helps release teams locate weak cryptography. Use its saved
reports to check which build contains the replacement. Then decide
what evidence you still need from the website. You can complete the
lesson in your browser.

The support call is a practice scenario. The two builds and certificate
reports are recorded lab results. No customer system was tested.

## Contents

1. [What goes into a container image?](#1-what-goes-into-a-container-image)
   - [1.1 What makes an image risky?](#11-what-makes-an-image-risky)
2. [Will a restart pick up the fix?](#2-will-a-restart-pick-up-the-fix)
3. [Find the copy that contains the fix](#3-find-the-copy-that-contains-the-fix)
   - [3.1 Why did one file produce six records?](#31-why-did-one-file-produce-six-records)
4. [Read your first certificate report](#4-read-your-first-certificate-report)
   - [4.1 Who should fix it?](#41-who-should-fix-it)
5. [How does the browser check the website?](#5-how-does-the-browser-check-the-website)
6. [Decide when to close the ticket](#6-decide-when-to-close-the-ticket)
   - [6.1 What evidence would let you close the ticket?](#61-what-evidence-would-let-you-close-the-ticket)
7. [Apply the same method to an old program](#7-apply-the-same-method-to-an-old-program)
   - [7.1 Choose your next check](#71-choose-your-next-check)

## 1. What goes into a container image?

Suppose your team runs the website on ten servers. Updating files by
hand gives you ten chances to miss one. Your team can package the
application, the files it needs and its startup instructions together.
That package is a **container image**.

Creating the package is called a **build**. Docker is one tool for the
job. Most builds start with a **base image** that supplies operating
system tools and libraries. A **library** is code the application can
reuse. A build step can add a **layer** of changes, such as installing
a library or copying the website's files.

A **container** is an isolated environment where the application runs.
Docker can start ten containers from one image. If the base image included
an outdated library and the build left it in place, all ten inherit it,
even if your team never added that library to its project.

A team can upload (**push**) an image to a **registry**, a service
that stores images. Servers download (**pull**) the same build to start
their containers. Follow the old library in the diagram. Which input
would you have to update to fix it at its source?

<a href="../diagrams/masterclasses/image-build-path.svg">
  <picture>
    <source media="(max-width: 700px)" srcset="../diagrams/masterclasses/image-build-path-mobile.svg">
    <img alt="A project folder supplies website files. A base image supplies an old library that reaches both containers through the registry." src="../diagrams/masterclasses/image-build-path.svg">
  </picture>
</a>

In this example, start with the base image. A search through the
website's source files alone would miss the library.

### 1.1 What makes an image risky?

Before shipping an image, ask three questions.

1. **Where did it come from?** Check who published the base image and
   which exact version the build used.
2. **What did we inherit?** Compare installed software versions with
   published security advisories. Update affected software and rebuild.
3. **What did we add?** Review the files copied into the image. Leave out
   demos, unused programs and secrets such as passwords and private keys.

We'll focus on the last two questions. The old library and our expired
certificate both involve **cryptography**, the technology a browser uses
to identify a website and protect the connection.

A **digital signature** lets someone check who signed a message and
whether it changed. The server uses a **private key** to sign. A browser
uses the matching **public key** in the server's certificate to check
the signature.

The certificate is public. The private key must stay secret. Anyone who
downloads the image can read files packaged inside it. If a real private
key ships in an image, treat it as exposed and involve the key owner.
Deleting it from the next build leaves earlier copies in circulation.

[Docker's introduction to images and containers](https://docs.docker.com/learn/content/what-is-a-container/) ·
[NIST's guide to image risks, section 3.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf#page=25)

## 2. Will a restart pick up the fix?

A **Dockerfile** gives Docker the steps for building an image.
Our first exercise uses just two instructions. A `.pem` file can
store a certificate, a key or both. Here it holds one public certificate.

```dockerfile
FROM scratch
COPY A-server.pem /certs/A-server.pem
```

`FROM scratch` starts with an empty image. `COPY` takes the public
certificate named `A-server.pem` from the build folder and saves a copy
at `/certs/A-server.pem` inside the image. We left out the web server so
there is only one file to track.

Imagine this schedule.

1. At 9 a.m. you build image A with the expired certificate.
2. At 10 a.m. you replace the file on your laptop, keeping its name.
3. At 11 a.m. a teammate creates another container from image A.

**Your turn.** Which certificate is inside that container? Would restarting
it change your answer?

<details>
<summary>Check your prediction</summary>

The container has the expired certificate. `COPY` captured the file
at 9 a.m. The image is **immutable**, meaning that editing the original
file leaves that image unchanged. Restarting the container leaves it
with the old copy too.

To include the replacement, build image B from the updated folder.
Then **deploy** B by starting new containers from B and switching traffic
to them. Building B alone leaves existing containers running A.

</details>

## 3. Find the copy that contains the fix

We built image B after the replacement. Both images contain a file called
`A-server.pem`. How would you tell whether the contents changed?

A certificate **fingerprint** is a value calculated from the certificate's
contents. We used a calculation called SHA-256. Renaming the file
leaves the fingerprint unchanged.
An **image ID** identifies the whole local build.

We copied the certificates out of both images. Match the fingerprint
in the first row to one of the two below it. **Which image contains the developer's replacement?**

| Copy | Local image ID | Certificate fingerprint |
| --- | --- | --- |
| Laptop | — | `e336d623984d` |
| Image A | `47f5eeb48286` | `0d78a3134df7` |
| Image B | `ad1fbe16b02f` | `e336d623984d` |

Image B matches the replacement. We shortened the identifiers above.
In the [saved build comparison](../samples/cryptographic-discovery/release-check.json),
the full `sha256_fingerprint` under `rebuilt_image.extracted_certificate`
equals the one under `working_directory_after_replacement`. The value
under `original_image.extracted_certificate` differs.

Hold A. B passes the packaging check. We still need to find out which
certificate a customer receives.

### 3.1 Why did one file produce six records?

QuReddy’s `scan image` command uses a file scanner called Theia to
create a **cryptographic bill of materials**
(CBOM). Each lab image produced six records for one certificate file.
A record can describe a whole certificate, a key or an algorithm,
the method used to perform an operation.

The **issuer** is the organization that signs the certificate. Its
signature associates the server's identity with its public key. In
image A the issuer used RSA to sign and MD5 to make a short summary
of data called a **digest**.

In `RSA-1024`, the number is the size of the key in bits. Which branch
explains why renewing the certificate with the same key could leave a
weakness in place?

<a href="../diagrams/masterclasses/image-certificate-records.svg">
  <picture>
    <source media="(max-width: 700px)" srcset="../diagrams/masterclasses/image-certificate-records-mobile.svg">
    <img alt="The certificate points to an issuer signature made with RSA and MD5 and a public key described by an RSA-1024 record. All six records describe one file." src="../diagrams/masterclasses/image-certificate-records.svg">
  </picture>
</a>

Follow the public key branch. Both `RSA-1024` records describe the
same server key. Changing the issuer’s signing method leaves that key
unchanged.

A viewer may show **Unknown** for an image's grade. The inventory lists
what the scanner found. To assess the certificate, we checked the public
file we extracted from each image.

## 4. Read your first certificate report

The saved QuReddy 0.15.13 reports cover the same two public certificates
we extracted from the builds. We used `scan cert` to assess each file.

In the [original PDF](../samples/cryptographic-discovery/before.pdf),
find **Findings** near the bottom. Each row records one observation.
**Severity** tells you how urgently to review it. Start with the three
rows marked Critical or High.

**If you could extend only the expiry date, which problems would remain?**

| Finding | What it means | What we changed |
| --- | --- | --- |
| Critical · Weak issuer signature | [MD5 is unsafe for signatures](https://www.rfc-editor.org/rfc/rfc6151.html#section-2). The issuer used it here. | The lab issuer signed the replacement using SHA-256. |
| High · Expired certificate | The certificate stopped being valid on January 14, 2012. | We issued a certificate valid at the time of the test. |
| High · Weak public key | The 1,024-bit RSA key falls below the [2,048-bit minimum for a web server using RSA](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.5). | We generated a new 3,072-bit RSA key pair. |

Changing the date alone would leave the weak signature and key.
In the two reports below, find **Subject key** under **QuScore breakdown**.
Which value shows the team actually changed the key?

| [Original PDF · 400 F](../samples/cryptographic-discovery/before.pdf) | [Replacement PDF · 650 C](../samples/cryptographic-discovery/after.pdf) |
| --- | --- |
| [![Original report with one Critical and two High findings](../images/tunala-before.png)](../samples/cryptographic-discovery/before.pdf) | [![Replacement report with two informational observations](../images/tunala-after.png)](../samples/cryptographic-discovery/after.pdf) |

The Subject key row changes from 1,024 to 3,072 bits. Both PDFs label
that row `evidence/0000`. The label is local to each report. To verify it,
read `evidence[0].certificate.public_key_bits` in the
[original JSON](../samples/cryptographic-discovery/before.json) and
[replacement JSON](../samples/cryptographic-discovery/after.json).
Only two informational observations remain in the replacement report.

**Why did the replacement earn a C?** QuScore is QuReddy's rating of
[quantum threat exposure](../reports/quscore-methods.md#5-offline-certificates).
Higher scores indicate better preparation. The replacement still uses RSA,
one of the algorithms [NIST plans to phase out](https://csrc.nist.gov/pubs/ir/8547/final)
because of the threat from future quantum computers.
We supplied only the server certificate, so QuReddy also lacked the
issuer's key size. These grades apply to the files at the time of the scan.

### 4.1 Who should fix it?

OpenSSL is a collection of cryptography tools and libraries. We downloaded
the source for an old release, 1.0.2u, from GitHub and found 82 certificates. Which server used `A-server.pem`?

Searching for the filename led to a [test script](https://github.com/openssl/openssl/blob/e818b74be2170fbe957a07b0da4401c2b694b3b8/demos/tunala/test.sh#L10-L17)
that runs a demo on the developer's own machine.

That detail changes the assignment. If a demo slipped into the package,
ask the build owner to exclude it and inspect the rebuilt image. If the
website uses that demo credential, the service owner needs to replace
both the key and the certificate, then verify what customers receive.
We copied only the demo's public certificate into our lab images.

## 5. How does the browser check the website?

When a website address begins with `https://`, the browser and server
use **Transport Layer Security (TLS)** to set up an encrypted connection.
Their opening
exchange is called a **handshake**. The browser checks that the certificate
covers the [website name](https://www.rfc-editor.org/rfc/rfc9525.html#section-6),
is valid now and leads back to an issuer the browser trusts.

There are **two different signatures** to keep track of.

- **When the certificate is issued**, the issuer signs it. You can
  inspect this signature in a saved file.
- **When you connect**, the server signs a record of this handshake
  with its private key. The browser checks that signature with the
  public key in the certificate. The private key stays on the server.

Which message proves the server controls the private key? Read the
arrows from top to bottom. This example illustrates a successful
[full TLS 1.3 handshake](https://www.rfc-editor.org/rfc/rfc9846.html#figure-1)
where the server authenticates with a certificate. The two sides agree
on encryption settings, then use temporary keys to protect the rest of
the exchange. Each `Finished` message checks the exchange so far.

<a href="../diagrams/masterclasses/image-tls-handshake.svg">
  <picture>
    <source media="(max-width: 700px)" srcset="../diagrams/masterclasses/image-tls-handshake-mobile.svg">
    <img alt="The browser sends ClientHello. After ServerHello, the encrypted server messages include the certificate, a live signature and Finished. The browser sends Finished and requests a page after verification." src="../diagrams/masterclasses/image-tls-handshake.svg">
  </picture>
</a>

**Find steps 4 and 5.** Step 4 carries the certificate. Step 5,
[`CertificateVerify`](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.2),
proves that the server controls the matching key. A saved certificate
report can describe step 4. It cannot tell you whether a server completed
step 5 for this customer.

## 6. Decide when to close the ticket

Back to the customer who can't sign in. You verified the replacement in
image B. Imagine the team deploys B, but a check of the website still
returns the fingerprint from image A. The customer still sees the warning.

Some sites put a **proxy** in front of the application. It accepts the
browser's connection and forwards requests to the application over a
separate connection. If the proxy handles TLS, it presents its own
certificate. Which machine sends the certificate in each design below?

<a href="../diagrams/masterclasses/image-tls-proxy.svg">
  <picture>
    <source media="(max-width: 700px)" srcset="../diagrams/masterclasses/image-tls-proxy-mobile.svg">
    <img alt="In a direct connection the application presents its replacement certificate. In the second example the proxy still presents an expired certificate to the browser." src="../diagrams/masterclasses/image-tls-proxy.svg">
  </picture>
</a>

In the direct connection, the application presents the replacement.
In the second design, would rebuilding the application again fix the
warning?

<details>
<summary>Compare your answer with the investigation</summary>

Start with the proxy. The browser sees its certificate. Rebuilding
the application leaves the proxy's certificate unchanged. If the cause
is still unclear, trace the rest of the deployment.

1. Check which build each server is running. An older container may
   still be taking traffic.
2. Check whether the deployment supplies a different certificate at
   startup. A [mounted file](https://docs.docker.com/engine/storage/bind-mounts/#bind-mounting-over-existing-data)
   can hide the copy in the image.

Repeat the [website check](../scans/tls.md) for the customer's
hostname. Confirm the expected certificate, its validity and whether a
client can connect successfully before closing the ticket.

</details>

### 6.1 What evidence would let you close the ticket?

The lab established that B contained the replacement. Neither image ran
a website. For the customer’s hostname, check the deployed service with
`scan tls` and repeat the connection in a browser.

| What the new connection shows | What to do |
| --- | --- |
| Expected certificate and the browser accepts it | Confirm the customer can reach sign-in. Record the hostname, build, fingerprint and check time. |
| Old certificate | Keep the ticket open. Check the proxy and each server still taking traffic. |
| Timeout or no certificate | The deployed certificate is unknown. Check connectivity and repeat the test. |

The developer can confirm the packaging fix now. Support still needs
a successful connection through the customer’s route.

## 7. Apply the same method to an old program

Now try the same reasoning on a program. We knew that a Linux build of
QuReddy included an old version of OpenSSL to test older protocols.
The cryptographic inventory contained 10,935 items. In the folder
where we expected the program, it listed just one file, `openssl.cnf`.
That file contains settings.

**Would you conclude that the old program was gone?**

A cryptographic file inventory can miss installed software. We used
Syft to make a **software bill of materials** (SBOM) for the same image.
This inventory identifies software packages and executable files. It found [three copies of OpenSSL 1.0.2u](../samples/cryptographic-discovery/syft-openssl.json).
We checked what kind of computer each copy was built for.

| What we found | What we learned | Who should act? |
| --- | --- | --- |
| One Linux program | The build includes it to test older ways of making encrypted connections. | The team maintaining those checks should review the dependency. |
| Two macOS programs | The Linux build included files the [program selects only on macOS](../../src/qureddy/scanners/tls/openssl_probe/resolver.py#L239-L245). | The packaging team can exclude both and check the next build. |

The main OpenSSL program in this image was already a newer version.
Updating that one program would have left all three older copies in place.
An inventory tells you where to look. To learn which copy runs, check
how the application selects the program it starts.

### 7.1 Choose your next check

| Your question | What to inspect | QuReddy command |
| --- | --- | --- |
| Where is the file in the project? | The folder you downloaded from GitHub | `scan dir` |
| Did it get into the release? | The built image | `scan image` |
| What's wrong with this certificate? | The public certificate extracted from that image | `scan cert` |
| Which certificate does a client receive? | The running website's TLS connection | `scan tls` |

[Build the two images and inspect them step by step](../scans/check-image-contents.md).
The optional lab also shows how to trace the file through GitHub and
check whether the code that issues the next certificate could repeat the mistake.

[QuReddy](../../README.md) › [Documentation](../README.md) › [Masterclasses](README.md)
