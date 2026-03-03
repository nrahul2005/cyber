import { useState } from "react";

export default function UploadForm({ onUpload, busy }) {
  const [selectedFile, setSelectedFile] = useState(null);
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    if (!selectedFile) {
      setError("Select a file to encrypt.");
      return;
    }
    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    await onUpload(selectedFile, password);
    setSelectedFile(null);
    setPassword("");
    e.target.reset();
  };

  return (
    <form className="panel" onSubmit={handleSubmit}>
      <h3>Encrypt and Upload File</h3>
      <p className="hint">Supported formats: image, PDF, video, and documents.</p>
      {error && <p className="error">{error}</p>}
      <input type="file" onChange={(e) => setSelectedFile(e.target.files?.[0] || null)} />
      <input
        type="password"
        placeholder="Decryption password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />
      <button type="submit" disabled={busy}>
        {busy ? "Encrypting..." : "Encrypt + Store"}
      </button>
    </form>
  );
}

