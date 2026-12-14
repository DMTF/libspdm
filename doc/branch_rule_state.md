# libspdm Branch and Tag State

| Branch Name | Latest Tag | Supported Feature | Maintenance State |
|-------------|------------|-------------------|-------------------|
| main        | 4.0.0      | SPDM 1.4          | Maintained        |
| release-3.8 | 3.8.3      | SPDM 1.3          | Maintained        |
| release-2.3 | 2.3.3      | SPDM 1.2          | Not Maintained    |

## libspdm Branch and Tag Rule

* Versioning Rule
  * libspdm follows [Semantic Versioning](https://semver.org/).
  * The default development branch is `main`.
  * The name of release branch is `release-<major>.<minor>`.
  * The name of release tag is `<major>.<minor>.<patch>`.
* Development Branch Rule (`main`)
  * libspdm keeps all development (feature and bug fix) on development branch by default.
  * libspdm will prepare the tag major version change if there is incompatibility update. In this case, libspdm should create a release branch on the latest tag to maintain the compatibility.
* Release Branch Rule (`release-<major>.<minor>`)
  * libspdm will create a new branch based on the latest tag only if the main branch will have major version update.
  * libspdm will only maintain 1 latest release branch.
  * libspdm will stop new feature developement on the release branch.
  * libspdm will only sync the critical bug fixes (security fixes, critical specification compliance fixes) to the release branch.
* Release Tag Rule (`<major>.<minor>.<patch>`)
  * libspdm will create a release tag on development branch with quarterly cadence by default.
  * libspdm will create a release tag on release branch based on the need.
  * libspdm will update major version if there is feature addition breaking compatibility. In this case, a release branch must be created based on the latest tag.
  * libspdm will update minor version if there is feature addition with compatibility.
  * libspdm will update patch version if there is bug fix only.
  * libspdm will only update patch version for a release branch. The major version and minor version of a release branch are fixed.
