/**
 * The secrets client API. Start with {@link io.descoped.secrets.api.SecretManagerClient}; providers implement
 * {@link io.descoped.secrets.api.SecretManagerClientInitializer}.
 *
 * <p>The module declares {@code uses} for the provider service, so a provider module on the module path is resolved
 * at startup without the application requiring it.
 */
// "module": the providers named in qualified exports are not there when this module is compiled.
@SuppressWarnings("module")
module io.descoped.secrets.api {
    requires transitive io.descoped.service.provider.api;
    // Secret and SecretMemory are in the API; the providers also use its io.descoped.safe.tls and .crypto.
    requires transitive io.descoped.safe;
    // @NullMarked and @Nullable, for Kotlin: compile time only, and never transitive, so no user needs JSpecify.
    requires static org.jspecify;

    exports io.descoped.secrets.api;
    // HTTP/1.1, JSON and Base64 on guarded memory, for the providers that talk to a server; not part of the API.
    exports io.descoped.secrets.api.http to io.descoped.secrets.provider.google, io.descoped.secrets.provider.aws;

    uses io.descoped.secrets.api.SecretManagerClientInitializer;
}
