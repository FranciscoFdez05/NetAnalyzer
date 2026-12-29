// Descompresión DEFLATE (RFC 1951) para los cuerpos HTTP con gzip o deflate.
#pragma once

#include <cstddef>
#include <string>

// Descomprime gzip, zlib o DEFLATE sin cabecera. Devuelve lo que se pudo obtener aunque falte el final;
// false si los datos no son válidos o están incompletos. Nunca produce más de `maxOut` bytes.
bool inflateAny(const std::string& in, std::string& out, size_t maxOut);
