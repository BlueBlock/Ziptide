using Microsoft.Build.Framework;
using Microsoft.Build.Utilities;
using Mile.DotNet.Helpers;
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace NanaZip.Build.Tasks
{
    public class RefreshProjectResources : Task
    {
        [Required]
        public string? RootPath { get; set; }

        [Required]
        public bool BuildPreviewRelease { get; set; }

        static void ReplaceFileContentViaStringList(
            string FilePath,
            List<string> FromList,
            List<string> ToList)
        {
            if (FromList.Count != ToList.Count)
            {
                throw new ArgumentOutOfRangeException();
            }

            string Content = File.ReadAllText(FilePath, Encoding.UTF8);

            for (int Index = 0; Index < FromList.Count; ++Index)
            {
                Content = Content.Replace(FromList[Index], ToList[Index]);
            }

            if (Path.GetExtension(FilePath) == ".rc")
            {
                File.WriteAllText(FilePath, Content, Encoding.Unicode);
            }
            else
            {
                Text.SaveTextToFileAsUtf8WithBom(FilePath, Content);
            }
        }

        static List<string> ReleaseStringList = new List<string>
        {
            "DisplayName=\"Ziptide\"",
            "Name=\"BlueBlock.Ziptide\"",
            "<DisplayName>Ziptide</DisplayName>",
            "9F4D7B21-8C3A-4E62-A1D5-7B30E9C24A11",
            "return ::SHStrDupW(L\"Ziptide\", ppszName);",
            "<Content Include=\"..\\Assets\\PackageAssets\\**\\*\">",
            "Assets/NanaZip.ico",
            "Assets/NanaZipSfx.ico",
        };

        static List<string> PreviewStringList = new List<string>
        {
            "DisplayName=\"Ziptide Preview\"",
            "Name=\"BlueBlock.ZiptidePreview\"",
            "<DisplayName>Ziptide Preview</DisplayName>",
            "4C8E1A53-2F9B-4D74-96E1-5A82C1D73B22",
            "return ::SHStrDupW(L\"Ziptide Preview\", ppszName);",
            "<Content Include=\"..\\Assets\\PreviewPackageAssets\\**\\*\">",
            "Assets/NanaZipPreview.ico",
            "Assets/NanaZipPreviewSfx.ico",
        };

        static List<string> FileList = new List<string>
        {
            @"{0}\NanaZip.Core\SevenZip\CPP\7zip\Bundles\SFXCon\resource.rc",
            @"{0}\NanaZip.Core\SevenZip\CPP\7zip\Bundles\SFXSetup\resource.rc",
            @"{0}\NanaZip.Core\SevenZip\CPP\7zip\Bundles\SFXWin\resource.rc",
            @"{0}\NanaZip.Universal\SevenZip\CPP\7zip\UI\GUI\resource.rc",
            @"{0}\NanaZip.UI.Classic\SevenZip\CPP\7zip\UI\FileManager\resource.rc",
            @"{0}\NanaZip.UI.Modern\SevenZip\CPP\7zip\UI\FileManager\resource.rc",
            @"{0}\NanaZip.UI.Modern\NanaZip.ShellExtension.cpp",
            @"{0}\NanaZipPackage\Package.appxmanifest",
            @"{0}\NanaZipPackage\NanaZipPackage.wapproj",
        };

        public override bool Execute()
        {
            if (string.IsNullOrEmpty(RootPath))
            {
                Log.LogError("RootPath is required.");
                return false;
            }

            foreach (var FilePath in FileList)
            {
                ReplaceFileContentViaStringList(
                    string.Format(FilePath, RootPath),
                    BuildPreviewRelease ? ReleaseStringList : PreviewStringList,
                    BuildPreviewRelease ? PreviewStringList : ReleaseStringList);
            }

            return true;
        }
    }
}
