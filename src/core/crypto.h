// Criptografía mínima para LEER tráfico ya capturado con las claves que aporta el usuario: portable y sin
// dependencias. No sirve para proteger nada: no intenta ser de tiempo constante.
#pragma once

#include <cstdint>
#include <string>

// Los bloques binarios se pasan como std::string.
enum class HashAlg : uint8_t { Sha1, Sha256, Sha384 };

size_t hashSize(HashAlg a);
std::string hashOf(HashAlg a, const std::string& data);
std::string hmacOf(HashAlg a, const std::string& key, const std::string& data);
std::string tls12Prf(HashAlg a, const std::string& secret, const std::string& label, const std::string& seed, size_t len);
std::string hkdfExpandLabel(HashAlg a, const std::string& secret, const std::string& label, size_t len);  // TLS 1.3

// Descifran y comprueban la autenticación. false si no cuadra (clave equivocada o datos incompletos).
// En AEAD `data` lleva la etiqueta de 16 bytes al final.
bool aesGcmOpen(const std::string& key, const std::string& nonce, const std::string& aad, const std::string& data,
                std::string& out);
bool chachaPolyOpen(const std::string& key, const std::string& nonce, const std::string& aad, const std::string& data,
                    std::string& out);
bool aesCbcDecrypt(const std::string& key, const std::string& iv, const std::string& data, std::string& out);  // sin quitar relleno

std::string fromHex(const std::string& hex);  // "" si no es hexadecimal válido
std::string toHex(const std::string& data);
