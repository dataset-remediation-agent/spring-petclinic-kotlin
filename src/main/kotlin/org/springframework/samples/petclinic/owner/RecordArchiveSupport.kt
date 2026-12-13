/*
 * Copyright 2002-2017 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.springframework.samples.petclinic.owner

import java.io.ByteArrayInputStream
import java.io.File
import java.io.InvalidClassException
import java.io.ObjectInputFilter
import java.io.ObjectInputStream
import java.io.ObjectStreamClass

/**
 * Locates and reads archived owner record documents from the clinic's on-disk
 * archive tree. Kept as an object so controllers can reach it without adding a
 * new injected collaborator.
 */
object RecordArchiveSupport {

    private val archiveRoot = File(System.getProperty("java.io.tmpdir"), "petclinic-archive")

    /** A resolved handle to a single document within the archive tree. */
    data class ArchiveEntry(val base: File, val relativePath: String)

    /**
     * Apply basic path hygiene to the requested archive segment and resolve it
     * to an [ArchiveEntry]. Rejects obviously malformed segments before the
     * lookup runs.
     */
    fun stage(relativePath: String): ArchiveEntry {
        require(!relativePath.startsWith("/")) { "archive path must be relative" }
        require(!relativePath.contains('\\')) { "archive path must use forward slashes" }
        require(relativePath.none { it.code == 0 }) { "archive path must not contain a null byte" }
        return locateEntry(relativePath)
    }

    private fun locateEntry(relativePath: String): ArchiveEntry =
            ArchiveEntry(archiveRoot, relativePath)

    /**
     * Read the raw bytes of the archived document referenced by [entry].
     */
    fun readDocument(entry: ArchiveEntry): ByteArray {
        //CWE-22
        //SINK
        val root = archiveRoot.toPath().toRealPath()
        val document = File(entry.base, entry.relativePath).toPath().toRealPath()
        require(document != root && document.startsWith(root)) { "archive document must be inside the archive directory" }
        return document.toFile().readBytes()
    }

    /** Upper bound on an encoded preferences payload we will reconstruct. */
    private const val MAX_PREFERENCE_BYTES = 8 * 1024 * 1024

    /** A decoded preferences payload awaiting reconstruction. */
    class PreferenceBundle(val bytes: ByteArray)

    /**
     * Wrap a decoded preferences payload so the reconstruction pipeline can
     * carry it as a single value on its way to the profile restore step.
     */
    fun assemblePreferenceBundle(bytes: ByteArray): Any? {
        val bundle = PreferenceBundle(bytes)
        return openPreferenceStream(bundle)
    }

    // Number is needed for the serializable superclass of the numeric wrappers.
    private val preferenceClasses: List<Class<*>> = listOf(
            String::class.java, Boolean::class.javaObjectType, Int::class.javaObjectType,
            Long::class.javaObjectType, Double::class.javaObjectType, Float::class.javaObjectType,
            Short::class.javaObjectType, Byte::class.javaObjectType, Char::class.javaObjectType,
            Number::class.java)

    private fun openPreferenceStream(bundle: PreferenceBundle): Any? {
        require(bundle.bytes.size <= MAX_PREFERENCE_BYTES) { "preference payload too large" }
        val stream = object : ObjectInputStream(ByteArrayInputStream(bundle.bytes)) {
            override fun resolveClass(desc: ObjectStreamClass): Class<*> =
                    preferenceClasses.find { it.name == desc.name }
                            ?: throw InvalidClassException("Unsupported preference class")

            override fun resolveProxyClass(interfaces: Array<out String>): Class<*> =
                    throw InvalidClassException("Proxy classes are not supported in preferences")
        }
        return stream.use { acceptPreferenceStream(it) }
    }

    private fun acceptPreferenceStream(stream: java.io.ObjectInputStream): Any? {
        return restorePreferences(stream)
    }

    private fun restorePreferences(stream: java.io.ObjectInputStream): Any? {
        // Keep legacy scalar tokens; allow only concrete preference data types, never arbitrary objects.
        stream.setObjectInputFilter(ObjectInputFilter.Config.createFilter(
                "maxdepth=4;maxrefs=32;maxarray=0;maxbytes=$MAX_PREFERENCE_BYTES;" +
                        "java.lang.String;java.lang.Boolean;java.lang.Integer;java.lang.Long;" +
                        "java.lang.Double;java.lang.Float;java.lang.Short;java.lang.Byte;" +
                        "java.lang.Character;java.lang.Number;!*"))
        //CWE-502
        //SINK
        val restored = stream.readObject()
        if (restored != null && (restored.javaClass !in preferenceClasses || restored.javaClass == Number::class.java)) {
            throw InvalidClassException("Unsupported preference value")
        }
        return restored
    }
}
