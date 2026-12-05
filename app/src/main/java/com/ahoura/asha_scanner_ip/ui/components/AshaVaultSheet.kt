package com.ahoura.asha_scanner_ip.ui.components

import android.content.Intent
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ahoura.asha_scanner_ip.core.vault.AshaSealRequest
import com.ahoura.asha_scanner_ip.core.vault.AshaVault
import com.ahoura.asha_scanner_ip.core.vault.AshaVaultException
import com.ahoura.asha_scanner_ip.ui.theme.Accent
import com.ahoura.asha_scanner_ip.ui.theme.BlueC
import com.ahoura.asha_scanner_ip.ui.theme.BorderC
import com.ahoura.asha_scanner_ip.ui.theme.OnAccent
import com.ahoura.asha_scanner_ip.ui.theme.RedC
import com.ahoura.asha_scanner_ip.ui.theme.ShareTechMono
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceAltC
import com.ahoura.asha_scanner_ip.ui.theme.SurfaceC
import com.ahoura.asha_scanner_ip.ui.theme.TextMutedC
import com.ahoura.asha_scanner_ip.ui.theme.TextPrimaryC
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

@OptIn(ExperimentalMaterial3Api::class, ExperimentalEncodingApi::class)
@Composable
fun AshaVaultSheet(
    initialRawConfig: String = "",
    initialSealedKey: String = "",
    onDismiss: () -> Unit,
    onImportDecrypted: (String) -> Unit
) {
    val context = LocalContext.current
    val clipboardManager = LocalClipboardManager.current

    // A scanned or pasted asha://seal/ key opens the sheet in UNLOCK mode with
    // the key already filled in. Previously it landed in seal mode (or the key
    // was dropped), so a scanned locked config could not be opened at all.
    val incomingSealed = initialSealedKey.ifBlank {
        initialRawConfig.takeIf { it.trim().startsWith("asha://seal/") }.orEmpty()
    }.trim()
    var isSealMode by remember { mutableStateOf(incomingSealed.isEmpty() && initialRawConfig.isNotBlank()) }

    // Seal Form State
    var rawInput by remember { mutableStateOf(if (incomingSealed.isEmpty()) initialRawConfig else "") }
    var title by remember { mutableStateOf("VIP Proxy") }
    var note by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var expiryDays by remember { mutableStateOf(30) } // 7, 30, 90, 0 (never)
    var sealedBase64Result by remember { mutableStateOf<String?>(null) }

    // Open Form State
    var sealedInput by remember { mutableStateOf(incomingSealed) }
    var openPassword by remember { mutableStateOf("") }
    var openShowPassword by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = SurfaceC
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp)
                .verticalScroll(rememberScrollState())
        ) {
            // Header Tabs
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(SurfaceAltC)
                    .border(0.5.dp, BorderC, RoundedCornerShape(8.dp))
                    .padding(4.dp)
            ) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(6.dp))
                        .background(if (isSealMode) Accent else Color.Transparent)
                        .clickable { isSealMode = true; errorMessage = null }
                        .padding(vertical = 8.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "Seal / Lock Config",
                        color = if (isSealMode) OnAccent else TextPrimaryC,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.sp
                    )
                }

                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(6.dp))
                        .background(if (!isSealMode) Accent else Color.Transparent)
                        .clickable { isSealMode = false; errorMessage = null }
                        .padding(vertical = 8.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "Unlock / Import",
                        color = if (!isSealMode) OnAccent else TextPrimaryC,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.sp
                    )
                }
            }

            Spacer(Modifier.height(18.dp))

            if (isSealMode) {
                // ---- SEAL MODE ----
                Text(
                    text = "Lock your proxy config with AES-256-GCM encryption, optional password and expiration date.",
                    color = TextMutedC,
                    fontSize = 11.sp
                )

                Spacer(Modifier.height(12.dp))

                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    label = { Text("Config Title") },
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = Accent,
                        unfocusedBorderColor = BorderC,
                        focusedLabelColor = Accent
                    ),
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(Modifier.height(8.dp))

                OutlinedTextField(
                    value = rawInput,
                    onValueChange = { rawInput = it },
                    label = { Text("Raw Config (VLESS / Trojan / WARP)") },
                    maxLines = 3,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = Accent,
                        unfocusedBorderColor = BorderC,
                        focusedLabelColor = Accent
                    ),
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(Modifier.height(8.dp))

                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Password Protection (Optional)") },
                    singleLine = true,
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showPassword = !showPassword }) {
                            Icon(if (showPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility, null, tint = TextMutedC)
                        }
                    },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = Accent,
                        unfocusedBorderColor = BorderC,
                        focusedLabelColor = Accent
                    ),
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(Modifier.height(12.dp))

                // Expiry Selector
                Text("Expiration Period:", color = TextPrimaryC, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf(7 to "7 Days", 30 to "30 Days", 90 to "90 Days", 0 to "Never").forEach { (days, label) ->
                        val selected = expiryDays == days
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(6.dp))
                                .background(if (selected) Accent.copy(alpha = 0.15f) else SurfaceAltC)
                                .border(0.5.dp, if (selected) Accent else BorderC, RoundedCornerShape(6.dp))
                                .clickable { expiryDays = days }
                                .padding(vertical = 6.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = label,
                                color = if (selected) Accent else TextMutedC,
                                fontSize = 10.sp,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal
                            )
                        }
                    }
                }

                Spacer(Modifier.height(18.dp))

                Button(
                    onClick = {
                        if (rawInput.isBlank()) {
                            errorMessage = "Please enter a config to seal"
                            return@Button
                        }
                        val exp = if (expiryDays > 0) System.currentTimeMillis() + (expiryDays * 86_400_000L) else null
                        val sealed = AshaVault.seal(
                            AshaSealRequest(
                                configPayload = rawInput.trim(),
                                title = title.trim().ifBlank { "VIP Proxy" },
                                note = note.trim(),
                                expiresAt = exp,
                                password = password.takeIf { it.isNotBlank() }
                            )
                        )
                        sealedBase64Result = "asha://seal/" + Base64.encode(sealed)
                        errorMessage = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = Accent),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(46.dp)
                ) {
                    Icon(Icons.Default.Lock, null, tint = OnAccent)
                    Spacer(Modifier.width(8.dp))
                    Text("Encrypt & Generate .asha Link", color = OnAccent, fontWeight = FontWeight.Bold)
                }

                sealedBase64Result?.let { res ->
                    Spacer(Modifier.height(14.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(SurfaceAltC)
                            .border(0.5.dp, Accent.copy(alpha = 0.5f), RoundedCornerShape(8.dp))
                            .padding(10.dp)
                    ) {
                        Column {
                            Text("Sealed Vault Key:", color = Accent, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                            Spacer(Modifier.height(4.dp))
                            Text(res, color = TextPrimaryC, fontFamily = ShareTechMono, fontSize = 10.sp, maxLines = 3)
                            Spacer(Modifier.height(8.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = {
                                        clipboardManager.setText(AnnotatedString(res))
                                        Toast.makeText(context, "Copied to clipboard", Toast.LENGTH_SHORT).show()
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = Accent),
                                    shape = RoundedCornerShape(6.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Copy Key", color = OnAccent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                                Button(
                                    onClick = {
                                        val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                            putExtra(Intent.EXTRA_TEXT, res)
                                            type = "text/plain"
                                        }
                                        context.startActivity(Intent.createChooser(sendIntent, "Share Sealed Config"))
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = BlueC),
                                    shape = RoundedCornerShape(6.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Default.Share, null, tint = OnAccent, modifier = Modifier.size(14.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Share", color = OnAccent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }
                }
            } else {
                // ---- UNLOCK / OPEN MODE ----
                Text(
                    text = "Paste an asha://seal/... key or import a locked config.",
                    color = TextMutedC,
                    fontSize = 11.sp
                )

                Spacer(Modifier.height(12.dp))

                OutlinedTextField(
                    value = sealedInput,
                    onValueChange = { sealedInput = it },
                    label = { Text("Sealed Key (asha://seal/...)") },
                    maxLines = 3,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = Accent,
                        unfocusedBorderColor = BorderC,
                        focusedLabelColor = Accent
                    ),
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(Modifier.height(8.dp))

                OutlinedTextField(
                    value = openPassword,
                    onValueChange = { openPassword = it },
                    label = { Text("Password (If locked with password)") },
                    singleLine = true,
                    visualTransformation = if (openShowPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { openShowPassword = !openShowPassword }) {
                            Icon(if (openShowPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility, null, tint = TextMutedC)
                        }
                    },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = Accent,
                        unfocusedBorderColor = BorderC,
                        focusedLabelColor = Accent
                    ),
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(Modifier.height(18.dp))

                Button(
                    onClick = {
                        val trimmed = sealedInput.trim().removePrefix("asha://seal/").trim()
                        if (trimmed.isBlank()) {
                            errorMessage = "Please paste a sealed key"
                            return@Button
                        }
                        try {
                            val bytes = Base64.decode(trimmed)
                            val decrypted = AshaVault.open(bytes, openPassword.takeIf { it.isNotBlank() })
                            onImportDecrypted(decrypted)
                            Toast.makeText(context, "Config unlocked successfully!", Toast.LENGTH_SHORT).show()
                            onDismiss()
                        } catch (e: AshaVaultException) {
                            errorMessage = e.message
                        } catch (e: Exception) {
                            errorMessage = "Failed to decode key: ${e.message}"
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = Accent),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(46.dp)
                ) {
                    Icon(Icons.Default.LockOpen, null, tint = OnAccent)
                    Spacer(Modifier.width(8.dp))
                    Text("Unlock & Import Config", color = OnAccent, fontWeight = FontWeight.Bold)
                }
            }

            errorMessage?.let { err ->
                Spacer(Modifier.height(14.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(Color(0xFF3B1515))
                        .border(0.5.dp, RedC, RoundedCornerShape(8.dp))
                        .padding(10.dp)
                ) {
                    Text(err, color = Color(0xFFFFB4B4), fontSize = 11.sp)
                }
            }

            Spacer(Modifier.height(16.dp))
        }
    }
}
