using Microsoft.Build.Framework;
using Microsoft.Build.Utilities;
using Mile.DotNet.Helpers;
using System.IO;
using System.Xml;

namespace NanaZip.Build.Tasks
{
    public class RefreshProjectBuildNumberDate : Task
    {
        [Required]
        public string? FilePath { get; set; }

        [Required]
        public string? BuildNumberDate { get; set; }

        public override bool Execute()
        {
            if (FilePath is null || FilePath.Length == 0)
            {
                Log.LogError("FilePath is required.");
                return false;
            }

            if (BuildNumberDate is null || BuildNumberDate.Length == 0)
            {
                Log.LogError("BuildNumberDate is required.");
                return false;
            }

            string filePath = FilePath;

            XmlDocument Document = new XmlDocument();
            Document.PreserveWhitespace = true;
            Document.Load(filePath);

            XmlNode? ProjectNode = Document["Project"];
            if (ProjectNode == null)
            {
                Log.LogError(
                    "Cannot find Project node in the manifest.");
                return false;
            }

            XmlNode? PropertyGroupNode = ProjectNode["PropertyGroup"];
            if (PropertyGroupNode == null)
            {
                Log.LogError(
                    "Cannot find PropertyGroup node in the manifest.");
                return false;
            }

            XmlNode? NanaZipBuildNumberDateNode =
                PropertyGroupNode["NanaZipBuildNumberDate"];
            if (NanaZipBuildNumberDateNode == null)
            {
                Log.LogError(
                    "Cannot find NanaZipBuildNumberDate node in the manifest.");
                return false;
            }

            Text.SaveTextToFileAsUtf8WithBom(
                filePath,
                File.ReadAllText(filePath).Replace(
                    string.Format(
                        "<{0}>{1}</{0}>",
                        NanaZipBuildNumberDateNode.Name,
                        NanaZipBuildNumberDateNode.InnerText),
                    string.Format(
                        "<{0}>{1}</{0}>",
                        NanaZipBuildNumberDateNode.Name,
                        BuildNumberDate)));

            return true;
        }
    }
}
