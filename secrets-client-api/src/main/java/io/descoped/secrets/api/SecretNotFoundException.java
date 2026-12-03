package io.descoped.secrets.api;

import org.jspecify.annotations.Nullable;

import java.io.Serial;
import java.util.Objects;

/**
 * The secret, or the requested version of it, does not exist.
 */
// "exports": @Nullable in a signature, and JSpecify is not transitive on purpose; users never need it.
@SuppressWarnings("exports")
public class SecretNotFoundException extends SecretManagerException {

    @Serial
    private static final long serialVersionUID = 1L;

    /**
     * The name of the secret.
     */
    private final String secretName;

    /**
     * The requested version, or {@code null} for the latest.
     */
    private final @Nullable String secretVersion;

    /**
     * Creates the exception.
     *
     * @param secretName    the name of the secret
     * @param secretVersion the requested version, or {@code null} for the latest
     * @throws NullPointerException if {@code secretName} is {@code null}
     */
    public SecretNotFoundException(String secretName, @Nullable String secretVersion) {
        this(secretName, secretVersion, null);
    }

    /**
     * Creates the exception with a cause.
     *
     * @param secretName    the name of the secret
     * @param secretVersion the requested version, or {@code null} for the latest
     * @param cause         the cause, or {@code null}
     * @throws NullPointerException if {@code secretName} is {@code null}
     */
    public SecretNotFoundException(String secretName, @Nullable String secretVersion, @Nullable Throwable cause) {
        super(message(secretName, secretVersion), cause);
        this.secretName = secretName;
        this.secretVersion = secretVersion;
    }

    private static String message(String secretName, @Nullable String secretVersion) {
        Objects.requireNonNull(secretName, "secretName");
        return secretVersion == null
                ? "Secret '" + secretName + "' not found"
                : "Secret '" + secretName + "' version '" + secretVersion + "' not found";
    }

    /**
     * Returns the name of the secret.
     *
     * @return the name of the secret
     */
    public String secretName() {
        return secretName;
    }

    /**
     * Returns the requested version.
     *
     * @return the requested version, or {@code null} for the latest
     */
    public @Nullable String secretVersion() {
        return secretVersion;
    }
}
