package de.hans.mobile

import android.annotation.SuppressLint
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.webkit.WebViewAssetLoader

/** Non-secret profile: mirrors hans_rune_ui::ServerProfile. No secret field. */
data class ServerProfile(
    val name: String,
    val url: String,
    val username: String,
    val lastUsed: Long? = null
)

/** Runtime-only credentials. Never written to disk, a bundle or a log. */
data class RuntimeCredentials(
    val server: String,
    val user: String,
    val password: String
)

class MainActivity : AppCompatActivity() {
    private lateinit var form: LinearLayout
    private lateinit var nameInput: EditText
    private lateinit var serverInput: EditText
    private lateinit var userInput: EditText
    private lateinit var secretInput: EditText
    private lateinit var profileSpinner: Spinner
    private lateinit var webView: WebView
    private lateinit var disconnectButton: Button

    private val profiles = mutableListOf<ServerProfile>()
    private val profileNames = mutableListOf<String>("Choose…")
    private lateinit var profileAdapter: ArrayAdapter<String>

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(buildUi())
        profileAdapter = ArrayAdapter(this, android.R.layout.simple_spinner_item, profileNames)
        profileAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        profileSpinner.adapter = profileAdapter

        findViewById<Button>(R.id.connect_button).setOnClickListener { connect() }
        findViewById<Button>(R.id.save_button).setOnClickListener { saveProfile() }
        disconnectButton.setOnClickListener {
            webView.stopLoading()
            webView.loadUrl("about:blank")
            webView.visibility = View.GONE
            form.visibility = View.VISIBLE
            disconnectButton.visibility = View.GONE
            secretInput.text.clear()
        }
    }

    private fun buildUi(): View {
        form = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
            setPadding(24, 24, 24, 12)
        }
        nameInput = input("Profile name", InputType.TYPE_CLASS_TEXT)
        serverInput = input("Server URL (http/https)", InputType.TYPE_TEXT_VARIATION_URI)
        userInput = input("Username", InputType.TYPE_CLASS_TEXT)
        secretInput = input(
            "Password (runtime only)",
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        )
        profileSpinner = Spinner(this)
        val saveButton = Button(this).apply { text = "Save profile (no password stored)" }
        saveButton.id = R.id.save_button
        val connectButton = Button(this).apply { text = "Connect to Rune" }
        connectButton.id = R.id.connect_button
        form.addView(label("Server profile"))
        form.addView(nameInput)
        form.addView(serverInput)
        form.addView(userInput)
        form.addView(secretInput)
        form.addView(profileSpinner)
        form.addView(saveButton)
        form.addView(connectButton)
        form.addView(
            TextView(this).apply {
                text = "Credentials are never saved, logged or embedded in the app."
                textSize = 12f
                gravity = Gravity.CENTER
            }
        )

        webView = WebView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            visibility = View.GONE
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            val assetLoader = WebViewAssetLoader.Builder()
                .setDomain("hans.app")
                .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(context))
                .build()
            webViewClient = object : WebViewClient() {
                override fun shouldInterceptRequest(
                    view: WebView?,
                    request: WebResourceRequest?
                ): WebResourceResponse? = request?.url?.let { assetLoader.shouldInterceptRequest(it) }
            }
        }
        disconnectButton = Button(this).apply {
            text = "Disconnect"
            visibility = View.GONE
        }

        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.rgb(17, 17, 17))
            addView(form)
            addView(disconnectButton)
            addView(webView)
        }
    }

    private fun label(text: String): TextView = TextView(this).apply {
        this.text = text
        textSize = 14f
        setPadding(0, 8, 0, 4)
    }

    private fun input(hint: String, type: Int): EditText = EditText(this).apply {
        this.hint = hint
        inputType = type
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        )
    }

    private fun validServerURL(text: String): Boolean {
        val uri = Uri.parse(text)
        val scheme = uri.scheme?.lowercase() ?: return false
        return (scheme == "http" || scheme == "https") &&
            !uri.host.isNullOrEmpty() && uri.userInfo == null
    }

    private fun saveProfile() {
        val name = nameInput.text.toString().trim()
        val url = serverInput.text.toString().trim()
        val user = userInput.text.toString().trim()
        if (name.isEmpty() || !validServerURL(url) || user.isEmpty()) return
        if (profiles.any { it.name == name }) return
        profiles.add(ServerProfile(name, url, user, System.currentTimeMillis()))
        profileNames.add(name)
        profileAdapter.notifyDataSetChanged()
        nameInput.text.clear()
    }

    private fun connect() {
        var server = serverInput.text.toString().trim()
        var user = userInput.text.toString().trim()
        val chosen = profileSpinner.selectedItemPosition
        if (chosen > 0 && chosen <= profiles.size) {
            server = profiles[chosen - 1].url
            user = profiles[chosen - 1].username
        }
        val secret = secretInput.text.toString()
        if (!validServerURL(server) || user.isEmpty() || secret.isEmpty()) return
        // Credentials stay in memory for this navigation only. The bundled
        // index.html strips the secret from location.search before it imports
        // app.js, then calls app.start(secret). Never log this URL.
        val credentials = RuntimeCredentials(server, user, secret)
        val url = Uri.Builder()
            .scheme("https")
            .authority("hans.app")
            .appendPath("assets")
            .appendPath("RuneWeb")
            .appendPath("index.html")
            .appendQueryParameter("server", credentials.server)
            .appendQueryParameter("user", credentials.user)
            .appendQueryParameter("password", credentials.password)
            .build()
        secretInput.text.clear()
        form.visibility = View.GONE
        disconnectButton.visibility = View.VISIBLE
        webView.visibility = View.VISIBLE
        webView.loadUrl(url.toString())
    }
}
