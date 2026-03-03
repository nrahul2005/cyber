import { useState } from "react";

export default function FilesTable({ files, onDecrypt, onDelete }) {
  const [passwordMap, setPasswordMap] = useState({});

  return (
    <div className="panel">
      <h3>Encrypted Files</h3>
      {files.length === 0 ? (
        <p className="hint">No encrypted files uploaded yet.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Size (bytes)</th>
                <th>Created</th>
                <th>Decrypt</th>
                <th>Delete</th>
              </tr>
            </thead>
            <tbody>
              {files.map((file) => (
                <tr key={file.id}>
                  <td>{file.original_filename}</td>
                  <td>{file.mime_type}</td>
                  <td>{file.size_bytes}</td>
                  <td>{new Date(file.created_at).toLocaleString()}</td>
                  <td>
                    <div className="inline-actions">
                      <input
                        type="password"
                        placeholder="Password"
                        value={passwordMap[file.id] || ""}
                        onChange={(e) =>
                          setPasswordMap((prev) => ({
                            ...prev,
                            [file.id]: e.target.value
                          }))
                        }
                      />
                      <button onClick={() => onDecrypt(file.id, passwordMap[file.id] || "")}>Download</button>
                    </div>
                  </td>
                  <td>
                    <button className="danger" onClick={() => onDelete(file.id)}>
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

