## What does this change and why?

<!-- Describe the problem and how this PR solves it. Link the issue, e.g. "Closes #123". -->
<!-- If you ran into this in practice, tell us the setup (server software/version, JSch config, JDK). -->
<!-- If there is no issue and no real-world case behind it, please explain the motivation. -->

## Use of LLM / AI tools

<!-- Please always fill this in, we ask for it on every PR. -->
- [ ] No LLM / AI tool was used to find the problem or to create this change.
- [ ] An LLM / AI tool was used. Which one(s) and for what (finding the issue, writing code, writing tests, review)?

<!-- Model / tool: -->

I have read and understood every changed line and verified the behaviour myself (not only by the LLM's claim): <!-- yes / no, how -->

## Checklist

- [ ] The change is focused. Unrelated changes are in a separate PR or at least a separate commit.
- [ ] I added or updated tests that fail without the change (unit tests, or integration tests like `AlgorithmsIT` if the change is protocol-related).
- [ ] `./mvnw verify` passes locally (use `-DskipITs=false` for the integration tests, which need Docker).
- [ ] I ran `mvn formatter:format impsort:sort` and committed the result (the build fails otherwise).
- [ ] The code stays compatible with Java 8. Code for newer Java versions only goes into the matching `src/main/javaNN` directory.
- [ ] No public API was changed or removed, or the change is described above (and new public methods have Javadoc, including thrown exceptions).
- [ ] If the change affects protocol behaviour, key formats or algorithms: I tested against a real server (which one?) or referenced the RFC / OpenSSH behaviour.
