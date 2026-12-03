/**
 * SHA-256 and HMAC-SHA256 through the system's libcrypto, for request signing, with keys in guarded memory. Exported
 * only to the providers that sign requests; not part of the API.
 */
@NullMarked
package io.descoped.secrets.api.crypto;

import org.jspecify.annotations.NullMarked;
