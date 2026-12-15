# Repository Status, and Branch and Tag Rules

## Branch and Tag Status

| Branch Name | Latest Release Tag | Supported Features | Maintenance State |
|-------------|--------------------|--------------------|-------------------|
| main        | 4.0.0              | SPDM 1.0 to 1.4    | Maintained        |
| release-3.8 | 3.8.3              | SPDM 1.0 to 1.3    | Maintained        |
| release-2.3 | 2.3.3              | SPDM 1.0 to 1.2    | Not Maintained    |

Last updated on 15-Dec-2026.

## Branch and Tag Rules

* Versioning rules
    * libspdm releases follow [Semantic Versioning (`SemVer`)](https://semver.org/) version 2.0.0.
    * The development branch is `main`.
    * The name of a release branch is `release-<major version>.<minor version>`.
        * For example, `release-3.8`.
    * The name of a release tag is `<major version>.<minor version>.<patch version>`.
        * For example, `3.8.3`.
* Development branch rules (`main`)
    * New features are developed only on `main`.
    * After a `<major version>.<minor version>.0` release, `VERSION.md` and the version macros in
      `include/library/spdm_common_lib.h` name the next minor version as pending and unreleased,
      with `LIBSPDM_ALPHA` set to `0xFF`.
    * A backward-incompatible change to the public API is either opt-in or waits for the next major
      version.
        * The public API is the headers in `include/`, other than `include/internal/`, and the
          configuration macros in `include/library/spdm_lib_config.h`.
        * An opt-in change is enabled by a configuration macro whose default maintains the current
          API. An example is `LIBSPDM_HAL_PASS_SPDM_CONTEXT` in 3.x. The next major version
          typically removes the macro.
        * Otherwise `VERSION.md` and the version macros name the next major version as pending.
* Release branch rules (`release-<major version>.<minor version>`)
    * A release branch starts at its `<major version>.<minor version>.0` tag on `main`.
    * It takes only backward-compatible bug fixes, including security fixes, and build or CI
      maintenance. It takes no new features and no public API changes.
    * A fix that `main` also needs lands on `main` first and is then cherry-picked to the release
      branch.
    * Fixes are point fixes, and typically do not need new unit tests.
    * Only a release branch that the table above lists as Maintained takes fixes.
* Release tag rules (`<major version>.<minor version>.<patch version>`)
    * A `<major version>.<minor version>.0` tag is on `main`. A tag with a nonzero patch version is
      on its release branch.
    * At the tagged commit, `VERSION.md` and the version macros match the tag, and `LIBSPDM_ALPHA`
      is `0x00`.
    * Release candidates are tagged `<major version>.<minor version>.<patch version>-rc`, then
      `-rc2`, `-rc3` and so on, with `LIBSPDM_ALPHA` set to `0xFF`. They are published as GitHub
      pre-releases.
    * Each release tag has a GitHub release with release notes.
    * A published tag is never moved or deleted. Any change needs a new version.
