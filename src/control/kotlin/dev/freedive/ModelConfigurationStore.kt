package dev.freedive

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import androidx.core.content.edit
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

internal data class SavedModelConfiguration(val config: PlannerConfig, val rates: TokenRates?)

internal class ModelConfigurationStore(context: Context) {
    private val preferences = context.applicationContext.getSharedPreferences("saved_model", Context.MODE_PRIVATE)

    @Synchronized
    fun save(config: PlannerConfig, rates: TokenRates?) {
        require(config.storable() && (config.provider.requiresKey || config.token.isNotEmpty() ||
            config.provider == ModelProvider.CUSTOM))
        val data = JSONObject()
            .put("provider", config.provider.name)
            .put("url", config.baseUrl)
            .put("model", config.model)
            .put("token", config.token)
            .put("noThinking", config.noThinking)
            .put("inputRate", rates?.input?.toPlainString())
            .put("outputRate", rates?.output?.toPlainString())
            .toString()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val ciphertext = cipher.doFinal(data.toByteArray(Charsets.UTF_8))
        val encrypted = Base64.encodeToString(cipher.iv + ciphertext, Base64.NO_WRAP)
        check(preferences.edit().putString("configuration", encrypted).commit())
    }

    @Synchronized
    fun load(): SavedModelConfiguration? {
        val encrypted = preferences.getString("configuration", null) ?: return null
        return try {
            val sealed = Base64.decode(encrypted, Base64.NO_WRAP)
            require(sealed.size > IV_BYTES)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, sealed.copyOfRange(0, IV_BYTES)))
            val data = JSONObject(cipher.doFinal(sealed.copyOfRange(IV_BYTES, sealed.size))
                .toString(Charsets.UTF_8))
            val provider = ModelProvider.valueOf(data.getString("provider"))
            val config = PlannerConfig(data.getString("url"), data.getString("model"), data.getString("token"),
                data.optBoolean("noThinking"), provider)
            require(config.storable() && (provider.requiresKey || config.token.isNotEmpty() ||
                provider == ModelProvider.CUSTOM))
            val input = data.optString("inputRate").takeIf(String::isNotEmpty)
            val output = data.optString("outputRate").takeIf(String::isNotEmpty)
            val rates = if (input != null && output != null) TokenRates.parse(input, output) else null
            SavedModelConfiguration(config, rates)
        } catch (failure: GeneralSecurityException) {
            invalid(failure)
        } catch (failure: SecurityException) {
            invalid(failure)
        } catch (failure: IllegalArgumentException) {
            invalid(failure)
        } catch (failure: org.json.JSONException) {
            invalid(failure)
        }
    }

    @Synchronized
    fun clearSavedKey(provider: ModelProvider) {
        val saved = load()
        if (saved == null || saved.config.provider != provider) return
        if (saved.config.token.isEmpty()) return
        save(saved.config.copyWithToken(""), saved.rates)
    }

    @Synchronized
    fun clear() {
        check(preferences.edit().remove("configuration").commit())
    }

    @Synchronized
    fun hasSavedKey(provider: ModelProvider): Boolean =
        load()?.let { it.config.provider == provider && it.config.token.isNotEmpty() } == true

    private fun PlannerConfig.copyWithToken(token: String) = PlannerConfig(
        baseUrl, model, token, noThinking, provider, effort = effort, catalogImages = catalogImages
    )

    private fun PlannerConfig.storable() = isValid ||
        provider.requiresKey && token.isEmpty() && baseUrl == provider.url &&
            model.validModelId() && provider.acceptsPlanner(model)

    private fun invalid(failure: Exception): SavedModelConfiguration? {
        preferences.edit { remove("configuration") }
        Log.e("Freedive.Model", "Could not decrypt saved model configuration; removed it.", failure)
        return null
    }

    private fun key(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(KeyGenParameterSpec.Builder(KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .build())
        return generator.generateKey()
    }

    private companion object {
        const val KEY_ALIAS = "freedive_saved_model"
        const val IV_BYTES = 12
        const val TAG_BITS = 128
    }
}
