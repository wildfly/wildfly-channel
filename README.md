# wildfly-channel

`wildfly-channel` is a library to curates Maven artifacts provisioned by Galleon feature-packs (that are used by WildFly).

Read the [specification](https://github.com/wildfly/wildfly-channel/blob/main/doc/spec.adoc).

# Getting Help

For discussions, use the [WildFly Zulip chat](https://wildfly.zulipchat.com/).

# Report an issue

Use [GitHub issues](https://github.com/wildfly/wildfly-channel/issues) to report any issues. Please specify any relevant information including the versions of the `wildfly-channel` library, WildFly, Maven, and Java.

# Contribute

You can build the library by running:

```
mvn clean verify
```

# Release

Releases are published directly to Maven Central. Before releasing, make sure that:

* the `org.wildfly.channel` namespace has been verified in the [Central Portal](https://central.sonatype.com/);
* your Maven `settings.xml` has Central Portal user-token credentials under the `central` server ID; and
* your GPG key is available for signing the release artifacts.

From a clean checkout of `main`, prepare the release:

```
mvn release:prepare -Pcoverage
```

Then perform it:

```
mvn release:perform -Pcoverage
```

`release:perform` activates the `central-release` profile, signs the artifacts, and uploads them to Maven Central. Publication is requested automatically after the deployment has been validated. Monitor validation and publication on the [Central Portal deployments page](https://central.sonatype.com/publishing/deployments).

After publication succeeds, use the GitHub UI to create the release notes from the new tag at [the repository tags page](https://github.com/wildfly/wildfly-channel/tags).
