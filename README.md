# GFModules Oauth

This app is the OAuth2 authorization service for the 'Generieke Functies, lokalisatie en addressering' project of the
Ministry of Health, Welfare and Sport of the Dutch government. It provides OAuth2 authentication and
authorization services for other GFModules applications.

## Disclaimer

This project and all associated code serve solely as documentation
and demonstration purposes to illustrate potential system
communication patterns and architectures.

This codebase:

- Is NOT intended for production use
- Does NOT represent a final specification
- Should NOT be considered feature-complete or secure
- May contain errors, omissions, or oversimplified implementations
- Has NOT been tested or hardened for real-world scenarios

The code examples are only meant to help understand concepts and demonstrate possibilities.

By using or referencing this code, you acknowledge that you do so at your own
risk and that the authors assume no liability for any consequences of its use.

## Usage

The application is a FastAPI application, so you can use the FastAPI documentation to see how to use the application.

## Getting started

You can either run the application natively or in a docker container. If you want to run the application natively you
can take a look at the initialization steps in `docker/init.sh`.

The preferred way to run the application is through docker.

For a full project setup make sure you have the gfmodules-coordination docker compose
project running. For more information about setting up the whole project stack, read the GFModules development
[readme](https://github.com/minvws/gfmodules-coordination?tab=readme-ov-file#development)

See [local testing and development](#local-testing-and-development) to get something running quickly for testing purposes.

If you run Linux, make sure you export your user ID and group ID to synchronize permissions with the Docker user.

```bash
export NEW_UID=$(id -u)
export NEW_GID=$(id -g)
```

After this you can simply run `docker compose up`.

The application will be available at `http://localhost:8532` when the startup is completed.

### Local testing and development

For local testing and development, you can use the provided tools to generate dummy certificates and JWKS.
These are located in the `tools/` directory, and you can run the `generate_dummy_certs.sh` script to create the
necessary files in the `secrets/` directory.

```bash
./tools/generate_dummy_certs.sh <OIN_NUMBER>
```

Replace `<OIN_NUMBER>` with your OIN test value.

The project uses PKIoverheid certificates for mTLS client authentication.
For more information about PKIoverheid certificates, refer to the [Logius website](https://www.logius.nl/onze-dienstverlening/toegang/pkioverheid).

For testing purposes, certificate requests can be made through organizations listed in the [g4-trial repository](https://github.com/pkioverheid/g4-trial).


> [!NOTE]
> Signing keys are cached for the lifetime of the application process. Start a new deployment or restart the docker container **after**
> updating certificates so the application loads the new keys.

After generating the certificates, you can use the `run-oauth.sh` script to see how the OAuth server works.

```bash
./tools/run-oauth.sh
```

## Docker container builds

There are two ways to build a docker container from this application. The first is the default mode created with:

```bash
    make container-build
```

This will build a docker container that will run its migrations to the database specified in app.conf.

The second mode is a "standalone" mode, where it will not run migrations, and where you must explicitly specify
an app.conf mount.

```bash
    make container-build-sa
```

Both containers only differ in their init script and the default version will usually mount its own local src directory
into the container's /src dir.

## Contribution

As stated in the [Disclaimer](#disclaimer) this project and all associated code serve solely as documentation and
demonstration purposes to illustrate potential system communication patterns and architectures.

For that reason we will only accept contributions that fit this goal. We do appreciate any effort from the
community, but because our time is limited it is possible that your PR or issue is closed without a full justification.

If you plan to make non-trivial changes, we recommend opening an issue beforehand where we can discuss your
planned changes. This increases the chance that we might be able to use your contribution
(or it avoids doing work if there are reasons why we wouldn't be able to use it).

Note that all commits should be signed using a gpg key.

When starting to introduce changes, it is important to leave user specific files such as IDE or text-editor settings
outside the repository. For this, create a local `.gitignore` file and configure git like below.

```bash
git config --global core.excludesfile ~/.gitignore
```
