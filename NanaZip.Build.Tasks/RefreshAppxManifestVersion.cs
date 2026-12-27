using Microsoft.Build.Framework;
using Microsoft.Build.Utilities;
using Mile.DotNet.Helpers;
using System.IO;
using System.Xml;

namespace NanaZip.Build.Tasks
{
    public class RefreshAppxManifestVersion : Task
    {
        [Required]
        public string? FilePath { get; set; }

        [Required]
        public string? Version { get; set; }

        public override bool Execute()
        {
            if (FilePath is null || FilePath.Length == 0)
            {
                Log.LogError("FilePath is required.");
                return false;
            }

            if (Version is null || Version.Length == 0)
            {
                Log.LogError("Version is required.");
                return false;
            }

            string filePath = FilePath;

            XmlDocument Document = new XmlDocument();
            Document.PreserveWhitespace = true;
            Document.Load(filePath);

            XmlNode? PackageNode = Document["Package"];
            if (PackageNode == null)
            {
                Log.LogError("Cannot find Package node in the manifest.");
                return false;
            }

            XmlNode? IdentityNode = PackageNode["Identity"];
            if (IdentityNode == null)
            {
                Log.LogError("Cannot find Identity node in the manifest.");
                return false;
            }

            XmlAttribute? VersionAttribute = IdentityNode.Attributes?["Version"];
            if (VersionAttribute == null)
            {
                Log.LogError("Cannot find Version attribute in the manifest.");
                return false;
            }

            Text.SaveTextToFileAsUtf8WithBom(
               filePath,
               File.ReadAllText(filePath).Replace(
                   string.Format(
                       " {0}=\"{1}\"",
                       VersionAttribute.Name,
                       VersionAttribute.Value),
                   string.Format(
                       " {0}=\"{1}\"",
                       VersionAttribute.Name,
                       Version)));

            return true;
        }
    }
}
